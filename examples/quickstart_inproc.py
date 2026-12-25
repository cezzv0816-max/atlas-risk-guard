#!/usr/bin/env python3
"""Minimal 25-line in-process v2.1 quickstart with authoritative reference_prices & snapshot-gated confirm."""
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
    def broker_snapshot():
        now = datetime.now(timezone.utc).isoformat()
        return (
            {
                "captured_at": now,
                "reference_prices": {"BINANCE:BTC": 94150.0},
                "operator_summary": {
                    "account_balance": {"equity": 1000.0},
                    "position_exposure": {"rows": []},
                },
            },
            {},
        )

    with tempfile.TemporaryDirectory() as td:
        gate = PreTradeRiskGate(
            data_dir=td,
            config=GateConfig.standalone_rules_only(mode="enforce", max_loss_per_trade_pct=1.0),
            context_provider=broker_snapshot,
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
            "stop_price": 91400.0,
            "notional": 200.0,
            "ccy": "USD",
            "min_notional": 100.0,
            "step_size": 0.001,
        })
        print(f"decision={verdict['decision']} allow={verdict['allow']} ref={verdict['reference_price_source']} latency={verdict['latency_ms']}ms")
        assert verdict["allow"] is True
        resv_id = verdict["reservation"]["reservation_id"]
        # Confirm marks FILLED_PENDING_SNAPSHOT until broker_snapshot.captured_at >= confirmed_at:
        conf = gate.confirm_reservation(resv_id, account_id="main")
        assert conf is not None and conf["state"] == "FILLED_PENDING_SNAPSHOT"
        print(f"confirmed reservation={resv_id} state={conf['state']}")


if __name__ == "__main__":
    main()
