#!/usr/bin/env python3
"""Minimal 25-line in-process v2.0 quickstart: evaluate -> reserve -> confirm/release."""
from __future__ import annotations

import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from atlas_risk_guard import GateConfig, PreTradeRiskGate


def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        gate = PreTradeRiskGate(
            data_dir=td,
            config=GateConfig.standalone_rules_only(mode="enforce", max_loss_per_trade_pct=1.0),
        )
        verdict = gate.evaluate({
            "account_id": "main",
            "strategy_id": "trend-4h",
            "client_order_id": "ord-20261225-001",
            "venue": "BINANCE",
            "symbol": "BTC/USDT",
            "asset_class": "crypto",
            "side": "LONG",
            "entry_price": 94200.0,
            "mark_price": 94150.0,
            "stop_price": 91400.0,
            "notional": 200.0,
            "equity": 1000.0,
            "ccy": "USD",
            "min_notional": 100.0,
            "step_size": 0.001,
            "open_positions": [],
        })
        print(f"decision={verdict['decision']} allow={verdict['allow']} latency={verdict['latency_ms']}ms")
        assert verdict["allow"] is True
        resv_id = verdict["reservation"]["reservation_id"]
        # Once exchange confirms fill (or cancels), release the in-flight reservation:
        gate.confirm_reservation(resv_id, account_id="main")
        print(f"confirmed reservation={resv_id} active_remaining={len(gate.active_reservations())}")


if __name__ == "__main__":
    main()
