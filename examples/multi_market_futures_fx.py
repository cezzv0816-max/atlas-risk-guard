#!/usr/bin/env python3
"""Multi-market example: authoritative CME Futures specs, FX rates & China A-Shares (.SS vs .SZ) (v2.1)."""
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
    def multi_market_quotes():
        now = datetime.now(timezone.utc).isoformat()
        return (
            {
                "captured_at": now,
                "reference_prices": {
                    "CME:MNQ": 21000.0,
                    "SSE:600000.SS": 10.0,
                    "SZSE:600000.SZ": 10.0,
                },
                "fx_rates": {"USD/EUR": 0.92},
                "operator_summary": {
                    "account_balance": {"equity": 50000.0},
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
                base_ccy="EUR",
                max_loss_per_trade_pct=1.0,
                instrument_specs={
                    "CME:MNQ": {"contract_multiplier": 2.0, "quote_ccy": "USD", "step_size": 1.0},
                    "SSE:600000.SS": {"quote_ccy": "CNY"},
                    "SZSE:600000.SZ": {"quote_ccy": "CNY"},
                },
                fx_rates={"USD/EUR": 0.92, "CNY/EUR": 0.13},
                sector_map={
                    "CME:MNQ": "us_index",
                    "MT5:EURUSD": "fx_g10",
                    "NYSE:GOLD": "mining_equity",
                    "COMEX:GOLD": "metals",
                },
                estimated_fee_bps=4.0,
                estimated_slippage_bps=6.0,
                gap_risk_multiplier=1.1,
                trading_day_utc_offset_hours=8.0,
                trading_day_rollover_hour=21,
            ),
            context_provider=multi_market_quotes,
            fsync_audit=False,
        )

        # 1) CME MNQ futures: authoritative spec (mult=2.0, USD) + authoritative fx_rate (0.92 EUR/USD)
        r_mnq = gate.evaluate({
            "venue": "CME", "symbol": "MNQ", "asset_class": "futures", "side": "LONG",
            "entry_price": 21000.0, "stop_price": 20790.0, "quantity": 1, "ccy": "EUR",
        })
        print("[1] CME MNQ (EUR account):", r_mnq["decision"], "instrument=", r_mnq["instrument"])
        assert r_mnq["allow"] is True

        # 2) SSE vs SZSE suffixes preserved -> zero symbol collision
        r_ss = gate.evaluate({
            "venue": "SSE", "symbol": "600000.SS", "asset_class": "equity", "side": "LONG",
            "entry_price": 10.0, "stop_price": 9.7, "notional": 10000.0, "quote_ccy": "CNY", "ccy": "EUR",
        })
        r_sz = gate.evaluate({
            "venue": "SZSE", "symbol": "600000.SZ", "asset_class": "equity", "side": "LONG",
            "entry_price": 10.0, "stop_price": 9.7, "notional": 10000.0, "quote_ccy": "CNY", "ccy": "EUR",
        })
        print("[2] Distinct A-shares:", r_ss["instrument"], "vs", r_sz["instrument"])
        assert r_ss["instrument"] != r_sz["instrument"] and r_ss["allow"] and r_sz["allow"]


if __name__ == "__main__":
    main()
