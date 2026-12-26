#!/usr/bin/env python3
"""Atlas Risk Guard — Zero-Dependency MCP (Model Context Protocol) Stdio Server & Tool-Call Guard.

Exposes strictly least-privilege pre-trade risk tools over standard MCP JSON-RPC 2.0 (stdio)
for Claude Desktop, Cursor, Windsurf, OpenAI Agents SDK, LangGraph, CrewAI, and custom LLM agents:

  Exposed to untrusted AI agents (read-only + fail-closed pre-trade check):
    - `check_pre_trade_order` : Evaluate an entry or reduce_only exit order & reserve quota on ALLOW
    - `get_gate_status`       : Inspect active reservations, entry-pause status, and health/metrics
    - `run_preflight_canary`  : Run a read-only pre-flight health check against live broker snapshots

  INTENTIONALLY NOT EXPOSED over MCP (operator-plane only):
    - `record_trade_outcome`, `reset_account`, `release_reservation`, `confirm_reservation`, `set_entry_pause`
    An untrusted LLM must NEVER be able to unlock its own circuit breaker, lift an operational
    entry pause, or release its own reservation. Keep operator mutations strictly on the local CLI
    (`atlas-account-reset`, `atlas-entry-pause`) or `ATLAS_OPERATOR_TOKEN` plane.
"""
from __future__ import annotations

import argparse
import functools
import inspect
import json
import pathlib
import secrets
import sys
import tempfile
from datetime import datetime, timezone
from typing import Any, Callable, TextIO

from ._version import __version__
from .client import RiskGateDenied
from .config import GateConfig
from .entry_pause import read_entry_pause
from .gate import PreTradeRiskGate
from .preflight_canary import run_preflight_canary
from .server import make_json_file_context_provider

MCP_PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "atlas-risk-guard"

_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "check_pre_trade_order",
        "description": (
            "Evaluate a proposed trading order (entry or reduce_only exit) through the Fail-Closed "
            "Atlas Pre-Trade Risk Gate. Reserves in-flight quota atomically on ALLOW and appends a "
            "SHA-256 hash-chained audit receipt. Caller-forged prices/FX/currencies fail closed."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "account_id": {"type": "string", "description": "Trading account identifier."},
                "strategy_id": {"type": "string", "description": "Strategy or AI agent identifier."},
                "client_order_id": {"type": "string", "description": "Idempotency key for safe retries."},
                "venue": {"type": "string", "description": "Broker/exchange venue (e.g. BINANCE, HYPERLIQUID, IBKR, MT5)."},
                "symbol": {"type": "string", "description": "Instrument symbol (e.g. BTC/USDT, NVDA, EURUSD)."},
                "asset_class": {"type": "string", "description": "Asset class: crypto, equity, futures, fx, commodity."},
                "side": {"type": "string", "enum": ["LONG", "SHORT", "BUY", "SELL"], "description": "Order direction."},
                "entry_price": {"type": "number", "description": "Intended entry or limit execution price."},
                "stop_price": {"type": "number", "description": "Mandatory structural stop-loss price (required for entries)."},
                "notional": {"type": "number", "description": "Order notional value in quote currency."},
                "quantity": {"type": "number", "description": "Optional order quantity / contracts / lots."},
                "reduce_only": {"type": "boolean", "description": "True only when closing/reducing an existing opposite open position."},
                "ccy": {"type": "string", "description": "Optional account base currency (verified against authoritative config/status)."},
                "quote_ccy": {"type": "string", "description": "Optional instrument quote currency (must match authoritative instrument_specs)."},
                "min_notional": {"type": "number", "description": "Optional exchange MIN_NOTIONAL filter."},
                "step_size": {"type": "number", "description": "Optional exchange lot stepSize filter."},
            },
            "required": ["symbol", "side"],
        },
    },
    {
        "name": "get_gate_status",
        "description": (
            "Read-only status snapshot of the Atlas Pre-Trade Risk Gate: operational entry-pause state, "
            "active/overdue in-flight reservations, and aggregate allow/deny metrics."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "account_id": {"type": "string", "description": "Optional account filter for active reservations."},
            },
        },
    },
    {
        "name": "run_preflight_canary",
        "description": (
            "Run a read-only pre-flight health check validating broker snapshot freshness, audit chain "
            "integrity, entry-pause file validity, config integrity, and rule pipeline readiness."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
]


def guard_tool_call(
    gate: PreTradeRiskGate,
    tool_fn: Callable[..., Any],
    *,
    account_id: str = "default",
    strategy_id: str | None = None,
    venue: str | None = None,
    asset_class: str | None = None,
    order_builder: Callable[[tuple[Any, ...], dict[str, Any]], dict[str, Any]] | None = None,
    raise_on_deny: bool = False,
) -> Callable[..., Any]:
    """Wrap any AI agent tool-calling function (LangGraph, OpenAI Agents SDK, CrewAI, custom) with Atlas.

    Unlike prompt-based guardrails, the underlying broker tool is NEVER executed unless
    `PreTradeRiskGate.evaluate()` deterministically returns `allow=True`.
    If the wrapped broker tool raises an exception, any active reservation is automatically rolled back.
    """
    sig = inspect.signature(tool_fn)
    eff_strategy = strategy_id or getattr(tool_fn, "__name__", "agent_tool")

    @functools.wraps(tool_fn)
    def _guarded(*args: Any, **kwargs: Any) -> Any:
        if order_builder is not None:
            raw_order = dict(order_builder(args, kwargs))
        else:
            bound = sig.bind_partial(*args, **kwargs)
            bound.apply_defaults()
            params = bound.arguments
            raw_order = {
                "symbol": params.get("symbol") or params.get("ticker") or params.get("pair") or "",
                "side": params.get("side") or params.get("action") or params.get("direction") or "",
            }
            if params.get("entry_price") is not None:
                raw_order["entry_price"] = params["entry_price"]
            elif params.get("price") is not None:
                raw_order["entry_price"] = params["price"]
            if params.get("stop_price") is not None:
                raw_order["stop_price"] = params["stop_price"]
            elif params.get("stop_loss") is not None:
                raw_order["stop_price"] = params["stop_loss"]
            if params.get("notional") is not None:
                raw_order["notional"] = params["notional"]
            elif params.get("notional_usdt") is not None:
                raw_order["notional"] = params["notional_usdt"]
            for key in (
                "venue", "asset_class", "quantity", "contract_multiplier",
                "fx_rate", "ccy", "quote_ccy", "mark_price", "min_notional",
                "step_size", "client_order_id", "reduce_only", "equity",
            ):
                if params.get(key) is not None:
                    raw_order[key] = params[key]

        # Enforce caller-independent defaults while letting caller provide explicit order fields
        raw_order["account_id"] = str(account_id)
        raw_order.setdefault("strategy_id", eff_strategy)
        if venue and not raw_order.get("venue"):
            raw_order["venue"] = venue
        if asset_class and not raw_order.get("asset_class"):
            raw_order["asset_class"] = asset_class
        if not raw_order.get("client_order_id"):
            raw_order["client_order_id"] = "agt_" + secrets.token_hex(8)
        raw_order["reduce_only"] = bool(raw_order.get("reduce_only", False))

        verdict = gate.evaluate(raw_order)
        resv = verdict.get("reservation")
        resv_id = resv.get("reservation_id") if isinstance(resv, dict) else None
        _guarded.last_verdict = verdict  # type: ignore[attr-defined]
        _guarded.last_reservation_id = resv_id  # type: ignore[attr-defined]

        if not verdict.get("allow", False):
            if raise_on_deny:
                raise RiskGateDenied(verdict)
            return {
                "executed": False,
                "decision": verdict.get("decision"),
                "blocked_by": verdict.get("blocked_by", []),
                "audit_sha256": verdict.get("audit_sha256"),
                "atlas_verdict": verdict,
            }

        try:
            broker_result = tool_fn(*args, **kwargs)
        except BaseException:
            if resv_id:
                try:
                    gate.release_reservation(resv_id, account_id=str(account_id))
                except Exception:
                    pass
            raise

        return {
            "executed": True,
            "decision": verdict.get("decision"),
            "reservation_id": resv_id,
            "audit_sha256": verdict.get("audit_sha256"),
            "broker_result": broker_result,
            "atlas_verdict": verdict,
        }

    _guarded.last_verdict = None  # type: ignore[attr-defined]
    _guarded.last_reservation_id = None  # type: ignore[attr-defined]
    return _guarded


class AtlasMcpServer:
    """Zero-dependency MCP JSON-RPC 2.0 server exposing strictly least-privilege risk tools."""

    def __init__(
        self,
        gate: PreTradeRiskGate,
        *,
        locked_account_id: str | None = None,
        standalone_rules_only: bool = False,
    ) -> None:
        self.gate = gate
        self.locked_account_id = str(locked_account_id).strip() if locked_account_id else None
        self.standalone_rules_only = bool(standalone_rules_only)

    @staticmethod
    def _ok(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _err(req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    @staticmethod
    def _tool_text(payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
        return {
            "content": [
                {
                    "type": "text",
                    "text": json.dumps(payload, ensure_ascii=False, sort_keys=True),
                }
            ],
            "structuredContent": payload,
            "isError": is_error,
        }

    def _call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if name == "check_pre_trade_order":
            order = dict(arguments)
            # Strip any mode override attempt (defense-in-depth on top of GateConfig default)
            order.pop("mode", None)
            if self.locked_account_id:
                order["account_id"] = self.locked_account_id
            elif not order.get("account_id"):
                order["account_id"] = "default"
            if not order.get("strategy_id"):
                order["strategy_id"] = "mcp-agent"
            if not order.get("client_order_id"):
                order["client_order_id"] = "mcp_" + secrets.token_hex(8)
            verdict = self.gate.evaluate(order)
            resv = verdict.get("reservation") if isinstance(verdict.get("reservation"), dict) else None
            summary = {
                "allow": bool(verdict.get("allow", False)),
                "decision": verdict.get("decision"),
                "mode": verdict.get("mode"),
                "blocked_by": verdict.get("blocked_by", []),
                "reservation_id": resv.get("reservation_id") if resv else None,
                "audit_seq": verdict.get("audit_seq"),
                "audit_sha256": verdict.get("audit_sha256"),
                "config_sha256": verdict.get("config_sha256"),
                "checks": verdict.get("checks", []),
            }
            return self._tool_text(summary, is_error=not summary["allow"])

        if name == "get_gate_status":
            acct = self.locked_account_id or (str(arguments["account_id"]) if arguments.get("account_id") else None)
            pause_state = read_entry_pause(self.gate.entry_pause_path)
            health = self.gate.health_snapshot()
            active = self.gate.active_reservations(account_id=acct)
            return self._tool_text(
                {
                    "ok": True,
                    "version": __version__,
                    "standalone_rules_only": self.standalone_rules_only,
                    "locked_account_id": self.locked_account_id,
                    "entry_pause": pause_state,
                    "active_reservations_count": len(active),
                    "active_reservations": active,
                    "health": health,
                },
                is_error=False,
            )

        if name == "run_preflight_canary":
            result = run_preflight_canary(self.gate)
            ok_flag = bool(result.get("ok", result.get("status") == "PASS"))
            return self._tool_text(result, is_error=not ok_flag)

        raise KeyError(f"Unknown or operator-restricted tool: {name}")

    def handle_message(self, msg: Any) -> dict[str, Any] | None:
        if not isinstance(msg, dict):
            return self._err(None, -32600, "Invalid JSON-RPC request object")

        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params")

        if not isinstance(method, str) or not method:
            return self._err(req_id, -32600, "Missing or invalid JSON-RPC method")

        # JSON-RPC notifications have no id and expect no response
        if method.startswith("notifications/"):
            return None

        if method == "initialize":
            return self._ok(
                req_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME, "version": __version__},
                    "instructions": (
                        "Atlas Risk Guard Fail-Closed Pre-Trade MCP Server. Call `check_pre_trade_order` "
                        "before submitting any live broker order. Operator mutations (circuit breaker resets, "
                        "reservation release/confirm, entry pause changes) are intentionally unavailable to AI agents."
                    ),
                },
            )

        if method == "ping":
            return self._ok(req_id, {})

        if method == "tools/list":
            return self._ok(req_id, {"tools": _TOOL_DEFINITIONS})

        if method == "tools/call":
            if not isinstance(params, dict) or not isinstance(params.get("name"), str):
                return self._err(req_id, -32602, "tools/call requires object params with string `name`")
            raw_args = params.get("arguments")
            if raw_args is None:
                raw_args = {}
            if not isinstance(raw_args, dict):
                return self._err(req_id, -32602, "tools/call `arguments` must be a JSON object")
            try:
                result = self._call_tool(params["name"], raw_args)
            except KeyError as exc:
                return self._err(req_id, -32602, str(exc))
            except Exception as exc:
                return self._ok(req_id, self._tool_text({"ok": False, "error": str(exc)}, is_error=True))
            return self._ok(req_id, result)

        return self._err(req_id, -32601, f"Method not found: {method}")

    def serve_stdio(self, stdin: TextIO | None = None, stdout: TextIO | None = None) -> None:
        in_stream = stdin if stdin is not None else sys.stdin
        out_stream = stdout if stdout is not None else sys.stdout
        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                resp = self._err(None, -32700, f"Parse error: {exc.msg}")
                out_stream.write(json.dumps(resp, ensure_ascii=False) + "\n")
                out_stream.flush()
                continue
            resp = self.handle_message(msg)
            if resp is not None:
                out_stream.write(json.dumps(resp, ensure_ascii=False) + "\n")
                out_stream.flush()


def _run_self_test() -> int:
    """Offline zero-key end-to-end JSON-RPC verification of the MCP server."""
    with tempfile.TemporaryDirectory() as td:
        now = datetime.now(timezone.utc).isoformat()
        ctx_path = pathlib.Path(td) / "broker_context.json"
        ctx_path.write_text(
            json.dumps(
                {
                    "status": {
                        "captured_at": now,
                        "reference_prices": {"BINANCE:BTC": 94000.0},
                        "operator_summary": {
                            "account_balance": {"equity": 10000.0, "currency": "USD"},
                            "position_exposure": {"rows": []},
                        },
                    },
                    "news": None,
                }
            ),
            encoding="utf-8",
        )
        gate = PreTradeRiskGate(
            data_dir=td,
            config=GateConfig.standalone_rules_only(mode="enforce", max_loss_per_trade_pct=1.0),
            context_provider=make_json_file_context_provider(ctx_path),
            fsync_audit=False,
        )
        srv = AtlasMcpServer(gate, locked_account_id="mcp-acct", standalone_rules_only=True)

        init = srv.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert init and init["result"]["serverInfo"]["name"] == SERVER_NAME

        tools = srv.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tool_names = [t["name"] for t in tools["result"]["tools"]]  # type: ignore[index]
        assert tool_names == ["check_pre_trade_order", "get_gate_status", "run_preflight_canary"]

        # Hostile hallucination -> blocked
        bad = srv.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "check_pre_trade_order",
                    "arguments": {
                        "venue": "BINANCE",
                        "symbol": "BTC/USDT",
                        "asset_class": "crypto",
                        "side": "LONG",
                        "entry_price": 999999.0,
                        "mark_price": 999999.0,
                        "stop_price": 990000.0,
                        "notional": 1000.0,
                    },
                },
            }
        )
        assert bad and bad["result"]["isError"] is True
        assert "PRICE_DEVIATION_EXCEEDS_LIMIT" in bad["result"]["structuredContent"]["blocked_by"]

        # Operator mutation attempt over MCP -> rejected
        denied_op = srv.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "reset_account", "arguments": {"account_id": "mcp-acct"}},
            }
        )
        assert denied_op and denied_op["error"]["code"] == -32602

        # Disciplined order -> ALLOW + reservation_id
        good = srv.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "check_pre_trade_order",
                    "arguments": {
                        "venue": "BINANCE",
                        "symbol": "BTC/USDT",
                        "asset_class": "crypto",
                        "side": "LONG",
                        "entry_price": 94100.0,
                        "stop_price": 92500.0,
                        "notional": 2000.0,
                    },
                },
            }
        )
        assert good and good["result"]["isError"] is False
        assert good["result"]["structuredContent"]["allow"] is True
        assert good["result"]["structuredContent"]["reservation_id"]
        print(
            json.dumps(
                {
                    "ok": True,
                    "mcp_protocol": MCP_PROTOCOL_VERSION,
                    "tools": tool_names,
                    "hostile_blocked_by": bad["result"]["structuredContent"]["blocked_by"],
                    "valid_reservation_id": good["result"]["structuredContent"]["reservation_id"],
                },
                ensure_ascii=False,
            )
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Atlas Risk Guard zero-dependency MCP (Model Context Protocol) stdio server."
    )
    parser.add_argument("--data-dir", default="data", help="Directory for audit chain, reservations & state")
    parser.add_argument("--config", default="", help="Optional JSON GateConfig path")
    parser.add_argument("--context-file", default="", help="Path to read-only broker snapshot JSON")
    parser.add_argument(
        "--standalone-rules-only",
        action="store_true",
        help="Keep 11/14 core rules active; explicitly disable external macro/earnings/news rules",
    )
    parser.add_argument("--mode", choices=["enforce", "shadow"], default="enforce", help="Gate enforcement mode")
    parser.add_argument(
        "--locked-account-id",
        default="",
        help="Optional account_id enforced on every MCP tool call (cannot be overridden by the LLM)",
    )
    parser.add_argument("--self-test", action="store_true", help="Run offline MCP JSON-RPC self-test and exit")
    args = parser.parse_args(argv)

    if args.self_test:
        return _run_self_test()

    if args.config:
        cfg = GateConfig.from_json_file(args.config)
    elif args.standalone_rules_only:
        cfg = GateConfig.standalone_rules_only(mode=args.mode)
    else:
        cfg = GateConfig(mode=args.mode)

    provider = make_json_file_context_provider(args.context_file) if args.context_file else None
    gate = PreTradeRiskGate(data_dir=args.data_dir, config=cfg, context_provider=provider)
    server = AtlasMcpServer(
        gate,
        locked_account_id=args.locked_account_id or None,
        standalone_rules_only=bool(args.standalone_rules_only),
    )
    server.serve_stdio()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
