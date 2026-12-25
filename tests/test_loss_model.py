"""Unit tests for exchange rounding, contract_multiplier, fx_rate, and fee/slippage/gap loss model."""
from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from atlas_risk_guard import GateConfig, PreTradeRiskGate, apply_exchange_rounding, compute_loss_projection


class TestLossModel(unittest.TestCase):
    def test_step_size_and_min_notional_round_up(self):
        eff_not, eff_qty, amp = apply_exchange_rounding(
            raw_notional_quote=56.0,
            entry_price=100.0,
            contract_multiplier=1.0,
            min_notional=100.0,
            step_size=0.1,
        )
        self.assertAlmostEqual(eff_not, 100.0, places=6)
        self.assertAlmostEqual(eff_qty or 0.0, 1.0, places=6)
        self.assertGreater(amp, 1.75)

    def test_caller_step_size_cannot_weaken_configured_filter(self):
        # Configured step_size=10.0 on entry=100 rounds $10,050 up to 110 qty ($11,000)
        # Caller passes step_size=0.5 -> stricter configured result ($11,000) MUST win!
        lc = compute_loss_projection(
            raw_notional_quote=10050.0,
            entry_price=100.0,
            stop_pct=1.0,
            equity_base=10100.0,
            cfg_step_size=10.0,
            req_step_size=0.5,
            estimated_fee_bps=0.0,
            estimated_slippage_bps=0.0,
        )
        self.assertAlmostEqual(lc.effective_notional_quote, 11000.0, places=2)
        self.assertGreater(lc.projected_loss_pct or 0.0, 1.0)

    def test_fee_slippage_and_gap_buffer_enforced(self):
        # Raw stop is 0.90% on 100% notional/equity -> without fees looks like 0.90% <= 1.00%,
        # with 10bps fee + 10bps slippage (0.20%) -> effective stop 1.10% -> DENY!
        with tempfile.TemporaryDirectory() as td:
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(
                    max_loss_per_trade_pct=1.0,
                    estimated_fee_bps=10.0,
                    estimated_slippage_bps=10.0,
                    gap_risk_multiplier=1.0,
                    max_price_deviation_pct=0.0,
                ),
            )
            res = gate.evaluate({
                "symbol": "BTC", "asset_class": "crypto", "side": "LONG",
                "entry_price": 100.0, "stop_price": 99.1,  # 0.90% raw stop
                "notional": 1000.0, "equity": 1000.0, "open_positions": [],
            })
            self.assertFalse(res["allow"])
            self.assertIn("TRADE_RISK_EXCEEDS_LIMIT", res["blocked_by"])

    def test_contract_multiplier_and_fx_rate_and_mismatch_detection(self):
        with tempfile.TemporaryDirectory() as td:
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(
                    base_ccy="EUR",
                    fx_rates={"USD/EUR": 0.92},
                    instrument_specs={"CME:MNQ": {"contract_multiplier": 2.0, "quote_ccy": "USD"}},
                    max_loss_per_trade_pct=1.0,
                    estimated_fee_bps=0.0,
                    estimated_slippage_bps=0.0,
                    max_price_deviation_pct=0.0,
                ),
            )
            # CME MNQ: 1 contract * $2/pt * 21000 = $42,000 quote USD; EUR account with authoritative fx_rate=0.92 -> 38,640 EUR
            # 1.0% stop on 50,000 EUR equity -> 0.77% loss -> ALLOW
            ok = gate.evaluate({
                "venue": "CME", "symbol": "MNQ", "asset_class": "futures", "side": "LONG",
                "entry_price": 21000.0, "stop_price": 20790.0,
                "quantity": 1, "contract_multiplier": 2.0,
                "quote_ccy": "USD", "ccy": "EUR", "fx_rate": 0.92,
                "equity": 50000.0, "open_positions": [],
            })
            self.assertTrue(ok["allow"], ok)

            # Caller tries to spoof tiny fx_rate=0.0001 to shrink exposure -> FAIL CLOSED!
            spoof_fx = gate.evaluate({
                "venue": "CME", "symbol": "MNQ", "asset_class": "futures", "side": "LONG",
                "entry_price": 21000.0, "stop_price": 20790.0,
                "quantity": 1, "contract_multiplier": 2.0,
                "quote_ccy": "USD", "ccy": "EUR", "fx_rate": 0.0001,
                "equity": 50000.0, "open_positions": [],
            })
            self.assertFalse(spoof_fx["allow"])
            self.assertIn("FX_RATE_UNTRUSTED_OR_MISMATCH_FAIL_CLOSED", spoof_fx["blocked_by"])

            # Caller tries to spoof tiny contract_multiplier=0.01 -> FAIL CLOSED!
            spoof_mult = gate.evaluate({
                "venue": "CME", "symbol": "MNQ", "asset_class": "futures", "side": "LONG",
                "entry_price": 21000.0, "stop_price": 20790.0,
                "quantity": 1, "contract_multiplier": 0.01,
                "quote_ccy": "USD", "ccy": "EUR", "fx_rate": 0.92,
                "equity": 50000.0, "open_positions": [],
            })
            self.assertFalse(spoof_mult["allow"])
            self.assertIn("CONTRACT_MULTIPLIER_MISMATCH_FAIL_CLOSED", spoof_mult["blocked_by"])

            # Caller passes BOTH quantity*multiplier*entry ($42,000) AND wrong notional ($21,000) -> FAIL CLOSED!
            mismatch = gate.evaluate({
                "venue": "CME", "symbol": "MNQ", "asset_class": "futures", "side": "LONG",
                "entry_price": 21000.0, "stop_price": 20790.0,
                "quantity": 1, "contract_multiplier": 2.0,
                "notional": 21000.0,  # Forgot multiplier!
                "quote_ccy": "USD", "ccy": "EUR", "fx_rate": 0.92,
                "equity": 50000.0, "open_positions": [],
            })
            self.assertFalse(mismatch["allow"])
            self.assertIn("NOTIONAL_MULTIPLIER_MISMATCH", mismatch["blocked_by"])


if __name__ == "__main__":
    unittest.main()
