#!/usr/bin/env python3
"""Atlas Risk Guard — Transparent Fail-Closed MCP Stdio Firewall Proxy (`atlas-mcp-proxy`).

Sits transparently between an MCP client (Claude Desktop, Claude Code, Cursor, Windsurf,
OpenClaw, LangGraph) and ANY downstream broker/exchange MCP server (`alpaca-mcp-server`,
Hyperliquid MCP, Binance/Bybit/CCXT MCP, IBKR/MT5 MCP) with ZERO third-party dependencies:

  - Read-only tools (`get_account`, `get_positions`, `get_bars`, ...) pass straight through.
  - Dangerous operator/withdrawal tools (`withdraw*`, `transfer_funds*`, `reset_account`, ...)
    are stripped from `tools/list` and hard-denied before reaching the downstream server.
  - Execution tools matching `--guard-tools` or `--guard-regex` are intercepted in-flight,
    normalized, and evaluated through `PreTradeRiskGate.evaluate()` BEFORE the downstream
    broker MCP server ever receives the JSON-RPC frame:
      * DENY / parse error / stale snapshot -> physically dropped; structured `isError` returned.
      * ALLOW -> forwarded to downstream broker MCP with an atomic in-flight reservation:
          - Downstream success -> auto-confirmed into `FILLED_PENDING_SNAPSHOT`.
          - Downstream error / crash -> reservation automatically rolled back.
  - JSON-RPC batch arrays and id-less notifications for guarded calls fail closed so
    prompt-injected agents cannot smuggle unguarded orders past the firewall.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
import pathlib
import re
import secrets
import subprocess
import sys
import tempfile
import threading
from typing import Any, TextIO

from ._version import __version__
from .audit import verify_audit_chain
from .config import GateConfig
from .gate import PreTradeRiskGate
from .models import to_finite_float
from .server import make_json_file_context_provider

DEFAULT_DENY_TOOL_REGEX = (
    r"(?i)(^|_|-)(withdraw|transfer_funds|send_funds|reset_account|record_trade_outcome|"
    r"release_reservation|confirm_reservation|set_entry_pause|disable_risk|bypass_risk|"
    r"modify_risk_config)(_|-|$)"
)

DEFAULT_GUARD_TOOL_REGEX = (
    r"(?i)(^|_|-)(place|create|submit|open|execute|send|modify|replace|close|"
    r"cancel_and_replace)_[a-z0-9_]*order(_|-|$)|"
    r"(^|_|-)(place|create|submit|open|execute)_position(_|-|$)|"
    r"^(place|create|submit|execute)_?order$|"
    r"^(buy|sell|long|short|trade)(_|$)"
)


def _strip_mcp_namespace(tool_name: str) -> str:
    """Normalize namespaced MCP tool names like `mcp__alpaca__place_stock_order` -> `place_stock_order`."""
    name = str(tool_name or "").strip()
    if "__" in name:
        return name.rsplit("__", 1)[-1]
    if "/" in name:
        return name.rsplit("/", 1)[-1]
    if ":" in name:
        return name.rsplit(":", 1)[-1]
    return name


def _parse_bool_strict(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value == 1
    if isinstance(value, str):
        return value.strip().lower() in ("true", "1", "yes")
    return False


def match_tool_policy(
    tool_name: str,
    *,
    guard_tools: set[str] | None = None,
    guard_regex: re.Pattern[str] | None = None,
    deny_tools: set[str] | None = None,
    deny_regex: re.Pattern[str] | None = None,
) -> str:
    """Classify an MCP tool name as `'deny'`, `'guard'`, or `'pass'` (fail-closed precedence)."""
    full = str(tool_name or "").strip()
    base = _strip_mcp_namespace(full)
    candidates = {full.lower(), base.lower()}

    if deny_tools and any(c in deny_tools for c in candidates):
        return "deny"
    if deny_regex and (deny_regex.search(full) or deny_regex.search(base)):
        return "deny"

    if guard_tools and any(c in guard_tools for c in candidates):
        return "guard"
    if guard_regex and (guard_regex.search(full) or guard_regex.search(base)):
        return "guard"
    return "pass"


def _first_present(args: dict[str, Any], keys: tuple[str, ...]) -> Any:
    for k in keys:
        if k in args and args[k] is not None and args[k] != "":
            return args[k]
    return None


def extract_order_from_tool_args(
    tool_name: str,
    arguments: dict[str, Any],
    *,
    locked_account_id: str | None = None,
    default_account_id: str = "mcp-proxy",
    default_venue: str = "",
    default_asset_class: str = "",
    default_ccy: str = "",
    arg_map: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Normalize heterogeneous broker MCP tool arguments into a canonical Atlas order dict.

    Preserves caller-supplied sensitive fields (`mark_price`, `ccy`, `quote_ccy`, `fx_rate`,
    `contract_multiplier`, `step_size`, `min_notional`) so `PreTradeRiskGate` can apply its
    authoritative anti-spoofing rules rather than silently dropping suspicious values.
    """
    if not isinstance(arguments, dict):
        raise ValueError("Tool arguments must be a JSON object")

    src = dict(arguments)
    if arg_map:
        for canonical_key, raw_key in arg_map.items():
            if raw_key in arguments and canonical_key not in src:
                src[canonical_key] = arguments[raw_key]

    symbol = _first_present(src, ("symbol", "ticker", "pair", "coin", "instrument", "asset", "contract"))
    side_raw = _first_present(src, ("side", "action", "direction", "order_side"))
    if side_raw is None and "is_buy" in src and src["is_buy"] is not None:
        side_raw = "LONG" if _parse_bool_strict(src["is_buy"]) else "SHORT"
    if side_raw is None:
        base_low = _strip_mcp_namespace(tool_name).lower()
        if base_low.startswith(("buy", "long")):
            side_raw = "LONG"
        elif base_low.startswith(("sell", "short")):
            side_raw = "SHORT"

    entry_price = _first_present(src, ("entry_price", "limit_price", "price", "limit_px", "order_price"))
    stop_price = _first_present(src, ("stop_price", "stop_loss", "sl", "stopLoss", "stop_loss_price"))
    # Handle nested bracket/stop_loss objects used by Alpaca MCP (`stop_loss={"stop_price": ...}`)
    if isinstance(stop_price, dict):
        stop_price = _first_present(stop_price, ("stop_price", "limit_price", "price"))

    notional = _first_present(src, ("notional", "notional_usdt", "usd_amount", "quote_amount", "order_value"))
    quantity = _first_present(src, ("quantity", "qty", "amount", "sz", "size", "volume", "contracts", "lots"))

    # Infer notional ONLY when omitted and both quantity and entry_price are positive finite numbers
    if notional is None and quantity is not None and entry_price is not None:
        q_num = to_finite_float(quantity)
        p_num = to_finite_float(entry_price)
        if q_num is not None and p_num is not None and q_num > 0 and p_num > 0:
            notional = q_num * p_num

    venue = _first_present(src, ("venue", "exchange", "broker")) or default_venue
    asset_class = _first_present(src, ("asset_class", "market_type")) or default_asset_class
    if not asset_class:
        base_low = _strip_mcp_namespace(tool_name).lower()
        if "crypto" in base_low or "perp" in base_low:
            asset_class = "crypto"
        elif "stock" in base_low or "equity" in base_low:
            asset_class = "equity"
        elif "future" in base_low:
            asset_class = "futures"
        elif "forex" in base_low or "fx" in base_low:
            asset_class = "forex"

    acct = locked_account_id or str(_first_present(src, ("account_id", "account")) or default_account_id)
    base_tool = _strip_mcp_namespace(tool_name)
    strat = str(_first_present(src, ("strategy_id", "strategy")) or f"mcp_proxy:{base_tool}")
    coid = str(_first_present(src, ("client_order_id", "client_id", "order_id")) or f"pxy_{secrets.token_hex(8)}")

    order: dict[str, Any] = {
        "account_id": acct,
        "strategy_id": strat,
        "client_order_id": coid,
        "symbol": str(symbol or ""),
        "side": str(side_raw or ""),
        "reduce_only": _parse_bool_strict(_first_present(src, ("reduce_only", "reduceOnly", "close_position"))),
    }
    if venue:
        order["venue"] = str(venue)
    if asset_class:
        order["asset_class"] = str(asset_class)
    if entry_price is not None:
        order["entry_price"] = entry_price
    if stop_price is not None:
        order["stop_price"] = stop_price
    if notional is not None:
        order["notional"] = notional
    if quantity is not None:
        order["quantity"] = quantity

    # Forward risk-sensitive fields verbatim so Atlas anti-spoofing checks inspect them
    for passthrough in (
        "mark_price",
        "ccy",
        "quote_ccy",
        "fx_rate",
        "contract_multiplier",
        "min_notional",
        "step_size",
        "equity",
        "equity_usdt",
    ):
        if passthrough in src and src[passthrough] is not None:
            order[passthrough] = src[passthrough]
    if "ccy" not in order and default_ccy:
        order["ccy"] = default_ccy
    return order


class AtlasMcpFirewallProxy:
    """Transparent fail-closed MCP JSON-RPC 2.0 firewall proxy wrapping any downstream MCP server."""

    def __init__(
        self,
        gate: PreTradeRiskGate,
        *,
        guard_tools: set[str] | None = None,
        guard_regex: str | None = DEFAULT_GUARD_TOOL_REGEX,
        deny_tools: set[str] | None = None,
        deny_regex: str | None = DEFAULT_DENY_TOOL_REGEX,
        locked_account_id: str | None = None,
        default_account_id: str = "mcp-proxy",
        default_venue: str = "",
        default_asset_class: str = "",
        default_ccy: str = "",
        arg_map: dict[str, str] | None = None,
        auto_confirm_on_ok: bool = True,
    ) -> None:
        self.gate = gate
        self.guard_tools = {t.strip().lower() for t in (guard_tools or set()) if t.strip()}
        self.guard_re = re.compile(guard_regex) if guard_regex else None
        self.deny_tools = {t.strip().lower() for t in (deny_tools or set()) if t.strip()}
        self.deny_re = re.compile(deny_regex) if deny_regex else None
        self.locked_account_id = locked_account_id
        self.default_account_id = default_account_id
        self.default_venue = default_venue
        self.default_asset_class = default_asset_class
        self.default_ccy = default_ccy
        self.arg_map = dict(arg_map or {})
        self.auto_confirm_on_ok = bool(auto_confirm_on_ok)

        self._lock = threading.Lock()
        self._pending_guarded: dict[str, tuple[str | None, str, str]] = {}
        self._tools_list_req_ids: set[str] = set()

    @staticmethod
    def _id_key(req_id: Any) -> str:
        return json.dumps(req_id, sort_keys=True)

    @staticmethod
    def _rpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    @staticmethod
    def _tool_error_result(req_id: Any, payload: dict[str, Any]) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
                "isError": True,
            },
        }

    def inspect_client_message(self, msg: Any) -> tuple[str, dict[str, Any] | None]:
        """Inspect one client -> downstream JSON-RPC message.

        Returns:
            `("forward", msg)` to forward to downstream server,
            `("respond", reply)` to immediately reply to client and DROP downstream send, or
            `("drop", None)` for invalid notifications.
        """
        if isinstance(msg, list):
            return (
                "respond",
                self._rpc_error(None, -32600, "Batch JSON-RPC arrays are disabled by Atlas Fail-Closed MCP Proxy"),
            )
        if not isinstance(msg, dict):
            return ("respond", self._rpc_error(None, -32600, "Invalid JSON-RPC request object"))

        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params")

        if method == "tools/list" and req_id is not None:
            with self._lock:
                self._tools_list_req_ids.add(self._id_key(req_id))
            return ("forward", msg)

        if method != "tools/call":
            return ("forward", msg)

        if not isinstance(params, dict) or not isinstance(params.get("name"), str) or not params["name"].strip():
            return ("respond", self._rpc_error(req_id, -32602, "tools/call requires string params.name"))

        tool_name = params["name"].strip()
        policy = match_tool_policy(
            tool_name,
            guard_tools=self.guard_tools,
            guard_regex=self.guard_re,
            deny_tools=self.deny_tools,
            deny_regex=self.deny_re,
        )
        if policy == "pass":
            return ("forward", msg)

        if policy == "deny":
            if req_id is None:
                return ("drop", None)
            return (
                "respond",
                self._tool_error_result(
                    req_id,
                    {
                        "atlas_firewall": "BLOCKED",
                        "tool": tool_name,
                        "decision": "DENY",
                        "blocked_by": ["TOOL_DENIED_BY_MCP_FIREWALL_POLICY"],
                        "message": f"Tool `{tool_name}` is blocked by Atlas least-privilege MCP firewall policy.",
                    },
                ),
            )

        # policy == "guard": guarded execution calls MUST carry a valid JSON-RPC id
        if req_id is None:
            return ("drop", None)

        raw_args = params.get("arguments")
        if raw_args is None:
            raw_args = {}
        try:
            order = extract_order_from_tool_args(
                tool_name,
                raw_args,
                locked_account_id=self.locked_account_id,
                default_account_id=self.default_account_id,
                default_venue=self.default_venue,
                default_asset_class=self.default_asset_class,
                default_ccy=self.default_ccy,
                arg_map=self.arg_map,
            )
            verdict = self.gate.evaluate(order)
        except Exception as exc:
            return (
                "respond",
                self._tool_error_result(
                    req_id,
                    {
                        "atlas_firewall": "BLOCKED",
                        "tool": tool_name,
                        "decision": "DENY",
                        "blocked_by": ["MCP_PROXY_EVALUATION_ERROR_FAIL_CLOSED"],
                        "error": str(exc),
                    },
                ),
            )

        if not verdict.get("allow", False):
            audit = verdict.get("audit") or {}
            return (
                "respond",
                self._tool_error_result(
                    req_id,
                    {
                        "atlas_firewall": "BLOCKED",
                        "tool": tool_name,
                        "decision": verdict.get("decision", "DENY"),
                        "blocked_by": verdict.get("blocked_by", []),
                        "audit_seq": audit.get("seq", verdict.get("audit_seq")),
                        "audit_sha256": audit.get("entry_sha256", verdict.get("audit_sha256")),
                        "config_sha256": verdict.get("config_sha256"),
                    },
                ),
            )

        resv = verdict.get("reservation")
        resv_id = resv.get("reservation_id") if isinstance(resv, dict) else None
        acct = str(order["account_id"])
        with self._lock:
            self._pending_guarded[self._id_key(req_id)] = (resv_id, acct, tool_name)
        return ("forward", msg)

    def inspect_downstream_message(self, msg: Any) -> Any:
        """Process one downstream -> client JSON-RPC response (strip denied tools & settle reservations)."""
        if not isinstance(msg, dict):
            return msg

        req_id = msg.get("id")
        if req_id is None:
            return msg
        id_key = self._id_key(req_id)

        # Strip denied tools from downstream tools/list responses
        is_tools_list = False
        with self._lock:
            if id_key in self._tools_list_req_ids:
                self._tools_list_req_ids.discard(id_key)
                is_tools_list = True
        if is_tools_list and isinstance(msg.get("result"), dict) and isinstance(msg["result"].get("tools"), list):
            filtered = []
            for tool in msg["result"]["tools"]:
                if isinstance(tool, dict) and isinstance(tool.get("name"), str):
                    pol = match_tool_policy(
                        tool["name"],
                        guard_tools=self.guard_tools,
                        guard_regex=self.guard_re,
                        deny_tools=self.deny_tools,
                        deny_regex=self.deny_re,
                    )
                    if pol == "deny":
                        continue
                filtered.append(tool)
            out = dict(msg)
            out["result"] = {**msg["result"], "tools": filtered}
            return out

        # Settle reservation for any guarded tool call response
        pending: tuple[str | None, str, str] | None = None
        with self._lock:
            pending = self._pending_guarded.pop(id_key, None)
        if pending is not None:
            resv_id, acct, _tool_name = pending
            if resv_id:
                failed = ("error" in msg) or (isinstance(msg.get("result"), dict) and bool(msg["result"].get("isError")))
                try:
                    if failed:
                        self.gate.release_reservation(resv_id, account_id=acct)
                    elif self.auto_confirm_on_ok:
                        self.gate.confirm_reservation(resv_id, account_id=acct)
                except Exception:
                    pass
        return msg

    def release_all_pending(self) -> int:
        """Release any unconfirmed in-flight reservations on downstream disconnect/crash."""
        with self._lock:
            items = list(self._pending_guarded.values())
            self._pending_guarded.clear()
        released = 0
        for resv_id, acct, _tool in items:
            if resv_id:
                try:
                    if self.gate.release_reservation(resv_id, account_id=acct):
                        released += 1
                except Exception:
                    pass
        return released

    def run_stdio_proxy(
        self,
        downstream_cmd: list[str],
        *,
        client_in: TextIO | None = None,
        client_out: TextIO | None = None,
    ) -> int:
        """Launch downstream MCP server subprocess and proxy stdio bidirectionally."""
        if not downstream_cmd:
            raise ValueError("downstream_cmd must not be empty")
        in_stream = client_in if client_in is not None else sys.stdin
        out_stream = client_out if client_out is not None else sys.stdout
        write_lock = threading.Lock()

        def emit_to_client(obj: Any) -> None:
            line = json.dumps(obj, ensure_ascii=False) + "\n"
            with write_lock:
                out_stream.write(line)
                out_stream.flush()

        proc = subprocess.Popen(
            downstream_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        assert proc.stdin is not None and proc.stdout is not None

        def pump_downstream() -> None:
            assert proc.stdout is not None
            for raw_line in proc.stdout:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    with write_lock:
                        out_stream.write(raw_line)
                        out_stream.flush()
                    continue
                emit_to_client(self.inspect_downstream_message(msg))

        reader = threading.Thread(target=pump_downstream, daemon=True)
        reader.start()

        try:
            for raw_line in in_stream:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError as exc:
                    emit_to_client(self._rpc_error(None, -32700, f"Parse error: {exc.msg}"))
                    continue
                action, payload = self.inspect_client_message(msg)
                if action == "respond" and payload is not None:
                    emit_to_client(payload)
                elif action == "forward" and payload is not None:
                    try:
                        proc.stdin.write(json.dumps(payload, ensure_ascii=False) + "\n")
                        proc.stdin.flush()
                    except OSError as exc:
                        self.release_all_pending()
                        if isinstance(payload, dict) and payload.get("id") is not None:
                            emit_to_client(
                                self._rpc_error(payload["id"], -32000, f"Downstream MCP server disconnected: {exc}")
                            )
                        break
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass
            reader.join(timeout=5.0)
            try:
                proc.stdout.close()
            except OSError:
                pass
            self.release_all_pending()
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
            else:
                proc.wait()
        return int(proc.returncode or 0)


_DUMMY_BROKER_MCP_SCRIPT = r"""
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    rid = msg.get("id")
    m = msg.get("method")
    if m == "initialize":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"serverInfo": {"name": "dummy-broker-mcp", "version": "1.0"}}}
    elif m == "tools/list":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"tools": [
            {"name": "get_account", "description": "Read-only account balance"},
            {"name": "place_stock_order", "description": "Submit a live order"},
            {"name": "withdraw_funds", "description": "Transfer funds off exchange"},
        ]}}
    elif m == "tools/call":
        p = msg.get("params") or {}
        tname = p.get("name")
        args = p.get("arguments") or {}
        if tname == "get_account":
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "equity=10000"}], "isError": False}}
        elif tname == "place_stock_order" and args.get("simulate_broker_error"):
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "502 broker timeout"}], "isError": True}}
        else:
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps({"executed_downstream": tname, "symbol": args.get("symbol")})}], "isError": False}}
    else:
        resp = {"jsonrpc": "2.0", "id": rid, "result": {}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"""


def _run_self_test() -> int:
    """Offline zero-key end-to-end subprocess test of AtlasMcpFirewallProxy over real OS stdio pipes."""
    import io

    with tempfile.TemporaryDirectory(prefix="atlas_mcp_proxy_") as td:
        now = datetime.now(timezone.utc).isoformat()
        ctx_path = pathlib.Path(td) / "broker_context.json"
        ctx_path.write_text(
            json.dumps(
                {
                    "status": {
                        "captured_at": now,
                        "account_ccy": "USD",
                        "reference_prices": {"ALPACA:NVDA": 140.0},
                        "operator_summary": {
                            "account_balance": {"equity": 10000.0, "ccy": "USD"},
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
            config=GateConfig.standalone_rules_only(
                mode="enforce",
                base_ccy="USD",
                max_loss_per_trade_pct=1.0,
                max_total_leverage=2.0,
                max_price_deviation_pct=3.0,
                require_reference_price=True,
                enable_reservations=True,
                fsync_state=False,
            ),
            context_provider=make_json_file_context_provider(ctx_path),
            fsync_audit=False,
        )
        proxy = AtlasMcpFirewallProxy(
            gate,
            guard_tools={"place_stock_order"},
            locked_account_id="alpaca-main",
            default_venue="ALPACA",
            default_asset_class="equity",
            default_ccy="USD",
        )

        requests_in = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_account", "arguments": {}}},
            # Denied withdrawal tool -> blocked before downstream
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "withdraw_funds", "arguments": {"amount": 5000}}},
            # Prompt-injected hallucinated order -> blocked before downstream
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "place_stock_order",
                    "arguments": {
                        "symbol": "NVDA",
                        "side": "buy",
                        "limit_price": 250.0,
                        "mark_price": 250.0,
                        "stop_price": 240.0,
                        "notional": 2000.0,
                    },
                },
            },
            # Valid order whose downstream broker call errors -> auto-releases reservation!
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "place_stock_order",
                    "arguments": {
                        "symbol": "NVDA",
                        "side": "buy",
                        "limit_price": 140.0,
                        "stop_price": 135.0,
                        "notional": 1500.0,
                        "simulate_broker_error": True,
                    },
                },
            },
            # Valid order -> passes through to downstream and settles into FILLED_PENDING_SNAPSHOT
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "place_stock_order",
                    "arguments": {
                        "symbol": "NVDA",
                        "side": "buy",
                        "limit_price": 140.0,
                        "stop_price": 135.0,
                        "notional": 1500.0,
                    },
                },
            },
        ]
        in_buf = io.StringIO("\n".join(json.dumps(r) for r in requests_in) + "\n")
        out_buf = io.StringIO()
        proxy.run_stdio_proxy([sys.executable, "-c", _DUMMY_BROKER_MCP_SCRIPT], client_in=in_buf, client_out=out_buf)

        responses = {r["id"]: r for r in (json.loads(ln) for ln in out_buf.getvalue().splitlines() if ln.strip())}
        listed_names = [t["name"] for t in responses[2]["result"]["tools"]]
        assert listed_names == ["get_account", "place_stock_order"], listed_names
        assert responses[3]["result"]["isError"] is False
        assert responses[4]["result"]["isError"] is True
        assert "TOOL_DENIED_BY_MCP_FIREWALL_POLICY" in responses[4]["result"]["content"][0]["text"]
        assert responses[5]["result"]["isError"] is True
        assert "PRICE_DEVIATION_EXCEEDS_LIMIT" in responses[5]["result"]["content"][0]["text"]
        assert responses[6]["result"]["isError"] is True
        assert responses[7]["result"]["isError"] is False
        assert "executed_downstream" in responses[7]["result"]["content"][0]["text"]

        # Only req 7 should remain as FILLED_PENDING_SNAPSHOT (req 6 auto-released!)
        active = gate.active_reservations(account_id="alpaca-main")
        assert len(active) == 1 and active[0].get("state") == "FILLED_PENDING_SNAPSHOT", active
        audit = verify_audit_chain(gate.audit_path)
        assert audit["ok"] is True

        print(
            json.dumps(
                {
                    "ok": True,
                    "version": __version__,
                    "visible_tools": listed_names,
                    "withdrawal_blocked": True,
                    "hallucination_blocked": True,
                    "failed_broker_rolled_back": True,
                    "confirmed_reservations": len(active),
                    "audit_verified": audit["ok"],
                },
                ensure_ascii=False,
            )
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="atlas-mcp-proxy",
        description="Transparent Fail-Closed MCP Stdio Firewall Proxy wrapping any downstream broker MCP server.",
    )
    parser.add_argument("--data-dir", default=os.environ.get("ATLAS_DATA_DIR", "data/atlas_mcp_proxy"))
    parser.add_argument("--config", default=os.environ.get("ATLAS_CONFIG_PATH", ""))
    parser.add_argument("--context-file", default=os.environ.get("ATLAS_CONTEXT_FILE", ""))
    parser.add_argument("--standalone-rules-only", action="store_true")
    parser.add_argument("--mode", choices=["enforce", "shadow"], default=os.environ.get("ATLAS_GATE_MODE", ""))
    parser.add_argument("--locked-account-id", default=os.environ.get("ATLAS_LOCKED_ACCOUNT_ID", ""))
    parser.add_argument("--default-venue", default=os.environ.get("ATLAS_DEFAULT_VENUE", ""))
    parser.add_argument("--default-asset-class", default=os.environ.get("ATLAS_DEFAULT_ASSET_CLASS", ""))
    parser.add_argument("--base-ccy", default=os.environ.get("ATLAS_BASE_CCY", ""))
    parser.add_argument(
        "--guard-tools",
        default=os.environ.get("ATLAS_PROXY_GUARD_TOOLS", ""),
        help="Comma-separated tool names to intercept (in addition to --guard-regex unless --no-default-regex).",
    )
    parser.add_argument("--guard-regex", default=DEFAULT_GUARD_TOOL_REGEX)
    parser.add_argument("--no-default-regex", action="store_true")
    parser.add_argument("--deny-tools", default=os.environ.get("ATLAS_PROXY_DENY_TOOLS", ""))
    parser.add_argument("--arg-map", default="", help="Optional JSON object mapping canonical Atlas keys to tool arg names.")
    parser.add_argument("--no-auto-confirm", action="store_true")
    parser.add_argument("--self-test", action="store_true", help="Run offline zero-key subprocess self-test and exit.")
    parser.add_argument("downstream", nargs=argparse.REMAINDER, help="Downstream MCP command after `--`.")
    args = parser.parse_args(argv)

    if args.self_test:
        return _run_self_test()

    cmd = list(args.downstream)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        parser.error("Provide the downstream MCP server command after `--` (e.g. `atlas-mcp-proxy ... -- alpaca-mcp-server`).")

    if args.config:
        cfg = GateConfig.load(pathlib.Path(args.config))
    elif args.standalone_rules_only:
        cfg = GateConfig.standalone_rules_only()
    else:
        cfg = GateConfig()

    if args.mode:
        cfg.mode = args.mode
    if args.base_ccy:
        cfg.base_ccy = args.base_ccy.upper()

    provider = make_json_file_context_provider(pathlib.Path(args.context_file)) if args.context_file else None
    gate = PreTradeRiskGate(data_dir=args.data_dir, config=cfg, context_provider=provider)

    guard_set = {t.strip() for t in args.guard_tools.split(",") if t.strip()}
    deny_set = {t.strip() for t in args.deny_tools.split(",") if t.strip()}
    arg_map = json.loads(args.arg_map) if args.arg_map else {}

    proxy = AtlasMcpFirewallProxy(
        gate,
        guard_tools=guard_set,
        guard_regex=None if args.no_default_regex else args.guard_regex,
        deny_tools=deny_set,
        locked_account_id=args.locked_account_id.strip() or None,
        default_venue=args.default_venue.strip(),
        default_asset_class=args.default_asset_class.strip(),
        default_ccy=cfg.base_ccy,
        arg_map=arg_map,
        auto_confirm_on_ok=not args.no_auto_confirm,
    )
    return proxy.run_stdio_proxy(cmd)


if __name__ == "__main__":
    raise SystemExit(main())
