#!/usr/bin/env python3
"""Drop-in Tool-Call Risk Wrapper for LangGraph, OpenAI Agents SDK, CrewAI & Custom Agent Tools.

Demonstrates wrapping any LLM broker tool (`place_order`) with `atlas_risk_guard.guard_tool_call`
in ~10 lines of zero-dependency Python:
  - Hostile/hallucinated tool calls return structured JSON denials to the agent without ever
    touching the broker function.
  - Valid tool calls atomically reserve exposure before calling the broker.
  - Broker exceptions automatically roll back the reservation so ghost slots never lock out the desk.

Run self-test (zero API keys, zero third-party deps):
    python integrations/langgraph_openai_tool_guard.py --self-test
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import pathlib
import sys
import tempfile
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from atlas_risk_guard import GateConfig, PreTradeRiskGate, guard_tool_call


def build_guarded_order_tool(
    gate: PreTradeRiskGate,
    broker_place_order: Any,
    *,
    account_id: str = "agent-main",
    strategy_id: str = "langgraph-trader",
    venue: str = "HYPERLIQUID",
    asset_class: str = "crypto",
) -> Any:
    """Wrap any LangGraph / OpenAI Agents SDK / CrewAI order tool with Atlas Fail-Closed checks."""
    return guard_tool_call(
        gate,
        broker_place_order,
        account_id=account_id,
        strategy_id=strategy_id,
        venue=venue,
        asset_class=asset_class,
        order_builder=lambda _args, kw: {
            "symbol": kw["ticker"],
            "side": kw["action"],
            "entry_price": kw["limit_price"],
            "stop_price": kw["stop_loss"],
            "notional": kw["usd_amount"],
            "reduce_only": kw.get("reduce_only", False),
            **({"mark_price": kw["mark_price"]} if "mark_price" in kw else {}),
            **({"client_order_id": kw["client_order_id"]} if "client_order_id" in kw else {}),
        },
    )


def _run_self_test() -> int:
    broker_calls: list[dict[str, Any]] = []

    def place_order(
        *,
        ticker: str,
        action: str,
        limit_price: float,
        stop_loss: float,
        usd_amount: float,
        reduce_only: bool = False,
        mark_price: float | None = None,
        client_order_id: str | None = None,
        fail_broker: bool = False,
    ) -> dict[str, Any]:
        if fail_broker:
            raise ConnectionError("exchange 502 bad gateway")
        call = {
            "ticker": ticker,
            "action": action,
            "limit_price": limit_price,
            "stop_loss": stop_loss,
            "usd_amount": usd_amount,
        }
        broker_calls.append(call)
        return {"status": "submitted", "order": call}

    def snapshot() -> tuple[dict[str, Any], dict[str, Any]]:
        now = datetime.now(timezone.utc).isoformat()
        return (
            {
                "captured_at": now,
                "reference_prices": {"HYPERLIQUID:ETH": 3200.0},
                "operator_summary": {
                    "account_balance": {"equity": 10000.0, "currency": "USD"},
                    "position_exposure": {"rows": []},
                },
            },
            {},
        )

    with tempfile.TemporaryDirectory() as td:
        gate = PreTradeRiskGate(
            data_dir=td,
            config=GateConfig.standalone_rules_only(
                mode="enforce",
                max_loss_per_trade_pct=1.0,
                max_price_deviation_pct=2.0,
                max_orders_per_minute=2,
            ),
            context_provider=snapshot,
            fsync_audit=False,
        )
        safe_place_order = build_guarded_order_tool(gate, place_order)

        # 1) Hallucinated price + forged mark_price -> blocked, broker NEVER called
        r_deny = safe_place_order(
            ticker="ETH",
            action="LONG",
            limit_price=9999.0,
            mark_price=9999.0,
            stop_loss=9800.0,
            usd_amount=1000.0,
        )
        assert r_deny["executed"] is False
        assert "PRICE_DEVIATION_EXCEEDS_LIMIT" in r_deny["blocked_by"]
        assert len(broker_calls) == 0

        # 2) Broker exception rolls back reservation cleanly
        try:
            safe_place_order(
                ticker="ETH",
                action="LONG",
                limit_price=3210.0,
                stop_loss=3140.0,
                usd_amount=2000.0,
                fail_broker=True,
            )
            raise AssertionError("Expected ConnectionError")
        except ConnectionError:
            pass
        assert len(gate.active_reservations(account_id="agent-main")) == 0

        # 3) Valid call passes & executes broker tool
        r_ok = safe_place_order(
            ticker="ETH",
            action="LONG",
            limit_price=3210.0,
            stop_loss=3140.0,
            usd_amount=2000.0,
        )
        assert r_ok["executed"] is True and r_ok["reservation_id"]
        assert len(broker_calls) == 1

        # 4) Runaway retry loop trips 60s order rate limit (max_orders_per_minute=2; 2 prior evals passed)
        r_loop = safe_place_order(
            ticker="ETH",
            action="LONG",
            limit_price=3210.0,
            stop_loss=3140.0,
            usd_amount=1000.0,
        )
        assert r_loop["executed"] is False
        assert "ORDER_RATE_LIMIT_EXCEEDED" in r_loop["blocked_by"]
        assert len(broker_calls) == 1

        print(
            json.dumps(
                {
                    "ok": True,
                    "integration": "langgraph_openai_tool_guard",
                    "hallucination_blocked": r_deny["blocked_by"],
                    "valid_reservation_id": r_ok["reservation_id"],
                    "loop_blocked": r_loop["blocked_by"],
                },
                ensure_ascii=False,
            )
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Atlas tool-call guard for LangGraph / OpenAI Agents SDK.")
    parser.add_argument("--self-test", action="store_true", help="Run offline self-test and exit")
    args = parser.parse_args(argv)
    if args.self_test:
        return _run_self_test()
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
