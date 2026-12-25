#!/usr/bin/env python3
"""Guarding an autonomous AI / LLM trading agent against hallucinated prices, loops & tilt streaks (v2.1)."""
from __future__ import annotations

from datetime import datetime, timezone
import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from atlas_risk_guard import GateConfig, PreTradeRiskGate


def main() -> None:
    def authoritative_market_feed():
        now = datetime.now(timezone.utc).isoformat()
        return (
            {
                "captured_at": now,
                "reference_prices": {"HYPERLIQUID:BTC": 94000.0},
                "operator_summary": {
                    "account_balance": {"equity": 10000.0},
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
                max_price_deviation_pct=2.0,
                require_reference_price=True,
                max_single_order_notional=2500.0,
                max_orders_per_minute=2,
                max_consecutive_losses=3,
                consecutive_loss_cooldown_minutes=60.0,
                enable_reservations=False,
            ),
            context_provider=authoritative_market_feed,
            fsync_audit=False,
        )

        # 1) LLM hallucinates an entry price 15% away AND tries to spoof mark_price == entry_price -> BLOCKED!
        r1 = gate.evaluate({
            "account_id": "ai-acct", "strategy_id": "llm-agent",
            "venue": "HYPERLIQUID", "symbol": "BTC", "asset_class": "crypto", "side": "LONG",
            "entry_price": 80000.0, "mark_price": 80000.0, "stop_price": 78000.0,
            "notional": 500.0,
        })
        print("[1] Price hallucination (even with forged mark_price):", r1["decision"], r1["blocked_by"])
        assert "PRICE_DEVIATION_EXCEEDS_LIMIT" in r1["blocked_by"]

        # 2) Runaway tool-call loop fires 3 valid orders in <1s -> 3rd BLOCKED by rate limit
        valid = {
            "account_id": "ai-acct", "strategy_id": "llm-agent",
            "venue": "HYPERLIQUID", "symbol": "BTC", "asset_class": "crypto", "side": "LONG",
            "entry_price": 94000.0, "stop_price": 92000.0, "notional": 500.0,
        }
        assert gate.evaluate(valid)["allow"] is True
        assert gate.evaluate(valid)["allow"] is True
        r3 = gate.evaluate(valid)
        print("[2] Runaway loop 3rd order:", r3["decision"], r3["blocked_by"])
        assert "ORDER_RATE_LIMIT_EXCEEDED" in r3["blocked_by"]

        # 3) 3 consecutive losing trades trigger cooldown pause (and fake +50% PnL CANNOT unlock it!)
        for _ in range(3):
            gate.record_trade_outcome("ai-acct", pnl_pct=-0.8, equity=9760.0)
        gate.record_trade_outcome("ai-acct", pnl_pct=+50.0, equity=9760.0)
        r4 = gate.evaluate({**valid, "strategy_id": "other-strat"})
        print("[3] Post-3-loss-streak (even after +50% attempt):", r4["decision"], r4["blocked_by"])
        assert "CONSECUTIVE_LOSS_COOLDOWN_ACTIVE" in r4["blocked_by"]


if __name__ == "__main__":
    main()
