#!/usr/bin/env python3
"""Drop-in Fail-Closed Pre-Trade Risk Guard for TradingAgents / Kronos / Multi-Agent LLM Desks.

Designed for multi-agent LLM trading frameworks (e.g. `TauricResearch/TradingAgents`,
`shiyu-coder/Kronos`, AutoGen, CrewAI) whose final stage emits a trade decision dict or
free-form JSON block (`BUY` / `SELL` / `HOLD`), but lacks a deterministic pre-trade firewall.

Key guarantees:
  - `HOLD` / `NO_TRADE` decisions exit cleanly without consuming rate limits or reservations.
  - Malformed / ambiguous LLM output fails closed (`LLM_DECISION_PARSE_FAIL_CLOSED`).
  - Hallucinated entry prices (even if the agent self-reports `mark_price == entry_price`),
    missing/wide stops, currency spoofing (`quote_ccy`/`ccy`), and runaway loops all fail closed.
  - Automatic reservation rollback if the downstream broker order submission raises an exception.

Run self-test (zero API keys, zero third-party deps):
    python integrations/tradingagents_guard.py --self-test
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import pathlib
import re
import secrets
import sys
import tempfile
from typing import Any, Callable

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from atlas_risk_guard import GateConfig, PreTradeRiskGate

_JSON_BLOCK_RE = re.compile(r"\{[\s\S]*\}")
_HOLD_TOKENS = frozenset(("HOLD", "FLAT", "NONE", "NO_TRADE", "SKIP", "WAIT"))
_ACTION_TO_SIDE = {
    "BUY": "LONG",
    "LONG": "LONG",
    "OPEN_LONG": "LONG",
    "SELL": "SHORT",
    "SHORT": "SHORT",
    "OPEN_SHORT": "SHORT",
}


def parse_agent_decision(raw_decision: dict[str, Any] | str) -> dict[str, Any]:
    """Normalize a TradingAgents / Kronos decision dict or LLM JSON string strictly (fails closed)."""
    if isinstance(raw_decision, dict):
        data = dict(raw_decision)
    elif isinstance(raw_decision, str):
        text = raw_decision.strip()
        if text.upper() in _HOLD_TOKENS:
            return {"action": "HOLD"}
        match = _JSON_BLOCK_RE.search(text)
        if not match:
            raise ValueError("LLM decision string does not contain a valid JSON object")
        parsed = json.loads(match.group(0))
        if not isinstance(parsed, dict):
            raise ValueError("Parsed LLM decision must be a JSON object")
        data = parsed
    else:
        raise ValueError(f"Unsupported LLM decision type: {type(raw_decision).__name__}")

    raw_action = str(data.get("action") or data.get("decision") or data.get("side") or "").strip().upper()
    if raw_action in _HOLD_TOKENS:
        return {"action": "HOLD"}
    if raw_action not in _ACTION_TO_SIDE:
        raise ValueError(f"Unsupported or missing LLM trade action: {raw_action!r}")

    data["side"] = _ACTION_TO_SIDE[raw_action]
    data["action"] = raw_action
    return data


class TradingAgentsRiskGuard:
    """Wraps a TradingAgents / Kronos decision pipeline with Atlas Fail-Closed pre-trade checks."""

    def __init__(
        self,
        gate: PreTradeRiskGate,
        *,
        account_id: str = "agent-desk",
        strategy_id: str = "tradingagents",
        default_venue: str = "IBKR",
        default_asset_class: str = "equity",
    ) -> None:
        self.gate = gate
        self.account_id = account_id
        self.strategy_id = strategy_id
        self.default_venue = default_venue
        self.default_asset_class = default_asset_class

    def guard_and_execute(
        self,
        raw_decision: dict[str, Any] | str,
        execute_order: Callable[[dict[str, Any]], Any],
        *,
        ticker: str | None = None,
        client_order_id: str | None = None,
    ) -> dict[str, Any]:
        """Validate an LLM/multi-agent trade decision and execute only if Atlas returns ALLOW."""
        try:
            parsed = parse_agent_decision(raw_decision)
        except Exception as exc:
            return {
                "executed": False,
                "decision": "DENY",
                "blocked_by": ["LLM_DECISION_PARSE_FAIL_CLOSED"],
                "error": str(exc),
            }

        if parsed.get("action") == "HOLD":
            return {"executed": False, "decision": "HOLD_NO_ORDER", "blocked_by": []}

        symbol = str(parsed.get("symbol") or parsed.get("ticker") or ticker or "").strip()
        order: dict[str, Any] = {
            "account_id": self.account_id,
            "strategy_id": str(parsed.get("strategy_id") or self.strategy_id),
            "client_order_id": str(parsed.get("client_order_id") or client_order_id or ("ta_" + secrets.token_hex(8))),
            "venue": str(parsed.get("venue") or self.default_venue),
            "symbol": symbol,
            "asset_class": str(parsed.get("asset_class") or self.default_asset_class),
            "side": parsed["side"],
            "reduce_only": bool(parsed.get("reduce_only", False)),
        }
        entry = parsed.get("entry_price")
        if entry is None:
            entry = parsed.get("limit_price")
        if entry is None:
            entry = parsed.get("price")
        if entry is not None:
            order["entry_price"] = entry

        stop = parsed.get("stop_price")
        if stop is None:
            stop = parsed.get("stop_loss")
        if stop is not None:
            order["stop_price"] = stop

        notional = parsed.get("notional")
        if notional is None:
            notional = parsed.get("usd_amount")
        if notional is not None:
            order["notional"] = notional

        for opt in (
            "quantity", "ccy", "quote_ccy", "fx_rate", "contract_multiplier",
            "mark_price", "min_notional", "step_size",
        ):
            if parsed.get(opt) is not None:
                order[opt] = parsed[opt]

        verdict = self.gate.evaluate(order)
        resv = verdict.get("reservation") if isinstance(verdict.get("reservation"), dict) else None
        resv_id = resv.get("reservation_id") if resv else None

        if not verdict.get("allow", False):
            return {
                "executed": False,
                "decision": verdict.get("decision"),
                "blocked_by": verdict.get("blocked_by", []),
                "audit_sha256": verdict.get("audit_sha256"),
                "atlas_verdict": verdict,
            }

        try:
            broker_resp = execute_order(order)
        except BaseException:
            if resv_id:
                try:
                    self.gate.release_reservation(resv_id, account_id=self.account_id)
                except Exception:
                    pass
            raise

        return {
            "executed": True,
            "decision": verdict.get("decision"),
            "reservation_id": resv_id,
            "audit_sha256": verdict.get("audit_sha256"),
            "broker_result": broker_resp,
            "atlas_verdict": verdict,
        }


def _run_self_test() -> int:
    executed_orders: list[dict[str, Any]] = []

    def mock_broker(order: dict[str, Any]) -> dict[str, Any]:
        executed_orders.append(order)
        return {"broker_order_id": f"ord-{len(executed_orders)}", "symbol": order["symbol"]}

    def failing_broker(_order: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError("broker socket timeout")

    def live_snapshot() -> tuple[dict[str, Any], dict[str, Any]]:
        now = datetime.now(timezone.utc).isoformat()
        return (
            {
                "captured_at": now,
                "reference_prices": {"IBKR:NVDA": 140.0},
                "operator_summary": {
                    "account_balance": {"equity": 20000.0, "currency": "USD"},
                    "position_exposure": {"rows": []},
                },
            },
            {},
        )

    with tempfile.TemporaryDirectory() as td:
        cfg = GateConfig.standalone_rules_only(
            mode="enforce",
            max_loss_per_trade_pct=1.0,
            max_price_deviation_pct=2.0,
            fx_rates={"CNY/USD": 0.14},
            max_open_positions=3,
        )
        gate = PreTradeRiskGate(
            data_dir=td,
            config=cfg,
            context_provider=live_snapshot,
            fsync_audit=False,
        )
        guard = TradingAgentsRiskGuard(gate, account_id="ta-live", default_venue="IBKR", default_asset_class="equity")

        # 1) HOLD exits cleanly
        r_hold = guard.guard_and_execute("HOLD", mock_broker, ticker="NVDA")
        assert r_hold["executed"] is False and r_hold["decision"] == "HOLD_NO_ORDER"

        # 2) Malformed LLM prose fails closed
        r_mal = guard.guard_and_execute("I think NVDA looks super bullish today!", mock_broker, ticker="NVDA")
        assert r_mal["executed"] is False and "LLM_DECISION_PARSE_FAIL_CLOSED" in r_mal["blocked_by"]

        # 3) LLM hallucinates price + forges mark_price -> blocked
        r_hall = guard.guard_and_execute(
            'FINAL DECISION: {"action":"BUY","ticker":"NVDA","entry_price":999.0,"mark_price":999.0,"stop_loss":980.0,"notional":2000.0}',
            mock_broker,
        )
        assert r_hall["executed"] is False and "PRICE_DEVIATION_EXCEEDS_LIMIT" in r_hall["blocked_by"]

        # 4) Currency spoofing quote_ccy="CNY" to hide huge order -> blocked
        r_fx = guard.guard_and_execute(
            {"action": "BUY", "ticker": "NVDA", "entry_price": 140.0, "stop_loss": 137.0, "notional": 80000.0, "quote_ccy": "CNY"},
            mock_broker,
        )
        assert r_fx["executed"] is False and "INSTRUMENT_QUOTE_CCY_UNSPECIFIED_FAIL_CLOSED" in r_fx["blocked_by"]
        assert len(executed_orders) == 0

        # 5) Disciplined decision -> ALLOW + executed + reservation persisted
        r_ok = guard.guard_and_execute(
            'Final JSON: {"action":"BUY","ticker":"NVDA","entry_price":140.5,"stop_loss":137.0,"notional":4000.0}',
            mock_broker,
        )
        assert r_ok["executed"] is True and r_ok["reservation_id"]
        assert len(executed_orders) == 1
        assert len(gate.active_reservations(account_id="ta-live")) == 1

        # 6) Broker exception automatically rolls back the new reservation
        try:
            guard.guard_and_execute(
                {"action": "BUY", "ticker": "NVDA", "entry_price": 140.5, "stop_loss": 137.0, "notional": 4000.0},
                failing_broker,
            )
            raise AssertionError("Expected RuntimeError from failing_broker")
        except RuntimeError:
            pass
        assert len(gate.active_reservations(account_id="ta-live")) == 1

        print(
            json.dumps(
                {
                    "ok": True,
                    "integration": "tradingagents_guard",
                    "hostile_hallucination_blocked": r_hall["blocked_by"],
                    "currency_spoof_blocked": r_fx["blocked_by"],
                    "valid_reservation_id": r_ok["reservation_id"],
                },
                ensure_ascii=False,
            )
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Atlas Fail-Closed guard for TradingAgents / Kronos LLM desks.")
    parser.add_argument("--self-test", action="store_true", help="Run offline self-test and exit")
    args = parser.parse_args(argv)
    if args.self_test:
        return _run_self_test()
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
