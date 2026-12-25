"""Tests for account-level circuit breakers (daily loss, HWM drawdown, loss streak) & anti-fat-finger rules."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from atlas_risk_guard import GateConfig, PreTradeRiskGate


class TestCircuitBreakersAndFatFinger(unittest.TestCase):
    def _clean_order(self, **kw):
        base = {
            "account_id": "desk-1", "strategy_id": "ai-agent",
            "symbol": "BTC", "asset_class": "crypto", "side": "LONG",
            "entry_price": 100.0, "stop_price": 98.0, "mark_price": 100.0,
            "notional": 100.0, "equity": 1000.0, "open_positions": [],
        }
        base.update(kw)
        return base

    def test_daily_loss_cap_and_hwm_drawdown_and_consecutive_loss_cooldown(self):
        with tempfile.TemporaryDirectory() as td:
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(
                    max_daily_loss_pct=2.5,
                    max_drawdown_pct=8.0,
                    max_consecutive_losses=3,
                    consecutive_loss_cooldown_minutes=60.0,
                    enable_reservations=False,
                    estimated_fee_bps=0.0,
                    estimated_slippage_bps=0.0,
                    trust_request_reference_price=True,
                ),
                fsync_audit=False,
            )
            # Establish HWM = 1000, record 2 losses (-1.5% each = -3.0% daily >= 2.5% cap)
            gate.record_trade_outcome("desk-1", pnl_pct=-1.5, equity=985.0)
            gate.record_trade_outcome("desk-1", pnl_pct=-1.5, equity=970.0)
            r_daily = gate.evaluate(self._clean_order(equity=970.0))
            self.assertFalse(r_daily["allow"])
            self.assertIn("DAILY_LOSS_LIMIT_EXCEEDED", r_daily["blocked_by"])

            # 3rd consecutive loss pushing equity to 900 (10% HWM drawdown >= 8% cap) -> triggers all 3 breakers!
            gate.record_trade_outcome("desk-1", pnl_pct=-1.0, equity=900.0)
            r_all = gate.evaluate(self._clean_order(equity=900.0))
            self.assertFalse(r_all["allow"])
            self.assertIn("DAILY_LOSS_LIMIT_EXCEEDED", r_all["blocked_by"])
            self.assertIn("MAX_DRAWDOWN_HALT_ACTIVE", r_all["blocked_by"])
            self.assertIn("CONSECUTIVE_LOSS_COOLDOWN_ACTIVE", r_all["blocked_by"])

            # Tomorrow's trading day resets daily loss & expired cooldown, while HWM drawdown stays LATCHED until explicit operator reset!
            tomorrow = datetime.now(timezone.utc) + timedelta(days=1)
            snap, _ = gate._account_state.snapshot_for(
                "desk-1", "ai-agent", equity_base=1020.0, status={}, now=tomorrow,
                max_daily_loss_pct=2.5, max_drawdown_pct=8.0,
            )
            self.assertEqual(snap["daily_loss_pct"], 0.0)
            self.assertFalse(snap["daily_loss_halted"])
            self.assertEqual(snap["consecutive_losses"], 0)
            self.assertFalse(snap["cooldown_active"])
            self.assertTrue(snap["drawdown_halted"])

            # Explicit audited operator reset unlocks drawdown halt cleanly
            rst = gate.reset_account_circuit_breakers("desk-1", reset_hwm_to_equity=1020.0, reason="post-review", now=tomorrow)
            self.assertTrue(rst["ok"])
            r_ok = gate.evaluate(self._clean_order(equity=1020.0), now=tomorrow)
            self.assertTrue(r_ok["allow"], r_ok)

    def test_price_deviation_single_order_cap_and_runaway_rate_limit(self):
        with tempfile.TemporaryDirectory() as td:
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(
                    max_price_deviation_pct=2.0,
                    require_reference_price=True,
                    trust_request_reference_price=True,
                    max_single_order_notional=500.0,
                    max_single_order_equity_ratio=1.0,
                    max_orders_per_minute=2,
                    enable_reservations=False,
                    estimated_fee_bps=0.0,
                    estimated_slippage_bps=0.0,
                ),
                fsync_audit=False,
            )
            # Missing mark_price when require_reference_price=True -> DENY
            r_no_ref = gate.evaluate(self._clean_order(mark_price=None))
            self.assertFalse(r_no_ref["allow"])
            self.assertIn("REFERENCE_PRICE_MISSING_FAIL_CLOSED", r_no_ref["blocked_by"])

            # LLM fat-finger price 10% away from mark_price -> DENY
            r_dev = gate.evaluate(self._clean_order(entry_price=110.0, stop_price=108.0, mark_price=100.0))
            self.assertFalse(r_dev["allow"])
            self.assertIn("PRICE_DEVIATION_EXCEEDS_LIMIT", r_dev["blocked_by"])

            # Single order notional $600 > max_single_order_notional $500 -> DENY
            r_not = gate.evaluate(self._clean_order(notional=600.0, entry_price=100.0, stop_price=99.0))
            self.assertFalse(r_not["allow"])
            self.assertIn("SINGLE_ORDER_NOTIONAL_EXCEEDS_CAP", r_not["blocked_by"])

            # Rate limit: 2 orders allowed, 3rd within 60s -> ORDER_RATE_LIMIT_EXCEEDED!
            self.assertTrue(gate.evaluate(self._clean_order())["allow"])
            self.assertTrue(gate.evaluate(self._clean_order())["allow"])
            r_rate = gate.evaluate(self._clean_order())
            self.assertFalse(r_rate["allow"])
            self.assertIn("ORDER_RATE_LIMIT_EXCEEDED", r_rate["blocked_by"])


if __name__ == "__main__":
    unittest.main()
