#!/usr/bin/env python3
"""Multi-market example: CME Futures (multiplier=2), Forex (EUR/USD), and China A-Shares (.SS vs .SZ)."""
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
            config=GateConfig.standalone_rules_only(
                mode="enforce",
                max_loss_per_trade_pct=1.0,
                sector_map={
                    "CME:MNQ": "us_index",
                    "MT5:EURUSD": "fx_g10",
                    "NYSE:GOLD": "mining_equity",
                    "COMEX:GOLD": "metals",
                },
                estimated_fee_bps=4.0,
                estimated_slippage_bps=6.0,
                gap_risk_multiplier=1.1,
            ),
            fsync_audit=False,
        )

        # 1) CME MNQ futures: 1 contract * $2/pt * 21000 = $42,000 USD -> EUR account (fx_rate=0.92)
        r_mnq = gate.evaluate({
            "venue": "CME", "symbol": "MNQ", "asset_class": "futures", "side": "LONG",
            "entry_price": 21000.0, "stop_price": 20790.0,
            "quantity": 1, "contract_multiplier": 2.0,
            "quote_ccy": "USD", "ccy": "EUR", "fx_rate": 0.92,
            "equity": 50000.0, "open_positions": [],
        })
        print("[1] CME MNQ (EUR account):", r_mnq["decision"], "instrument=", r_mnq["instrument"])
        assert r_mnq["allow"] is True

        # 2) SSE vs SZSE suffixes preserved -> zero symbol collision
        r_ss = gate.evaluate({
            "venue": "SSE", "symbol": "600000.SS", "asset_class": "equity", "side": "LONG",
            "entry_price": 10.0, "stop_price": 9.7, "notional": 10000.0, "equity": 500000.0,
            "ccy": "CNY", "open_positions": [],
        })
        r_sz = gate.evaluate({
            "venue": "SZSE", "symbol": "600000.SZ", "asset_class": "equity", "side": "LONG",
            "entry_price": 10.0, "stop_price": 9.7, "notional": 10000.0, "equity": 500000.0,
            "ccy": "CNY", "open_positions": [],
        })
        print("[2] Distinct A-shares:", r_ss["instrument"], "vs", r_sz["instrument"])
        assert r_ss["instrument"] != r_sz["instrument"] and r_ss["allow"] and r_sz["allow"]


if __name__ == "__main__":
    main()
