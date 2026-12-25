"""Tests for pluggable custom rules, symbol identity, word-boundary macro regex, split freshness & stops."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from atlas_risk_guard import (
    EvaluationContext,
    GateConfig,
    PreTradeRiskGate,
    RiskCheck,
    run_preflight_canary,
    write_entry_pause,
)


class _BlockWeekendSymbolRule:
    """Example custom pluggable Rule registered at runtime."""

    name = "CUSTOM_BLOCKLIST"

    def evaluate(self, ctx: EvaluationContext) -> list[RiskCheck]:
        if ctx.instrument.symbol == "BANNED":
            return [RiskCheck(self.name, False, "CUSTOM_SYMBOL_BANNED", "Symbol on operator blocklist")]
        return [RiskCheck(self.name, True, "OK", "not banned")]


class TestRulesAndEdgeCases(unittest.TestCase):
    def test_explicit_venue_prevents_ss_sz_and_gold_collisions(self):
        with tempfile.TemporaryDirectory() as td:
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(
                    sector_map={"NYSE:GOLD": "mining_equity", "COMEX:GOLD": "metals"},
                    max_sector_positions=1,
                    estimated_fee_bps=0.0,
                    estimated_slippage_bps=0.0,
                    max_price_deviation_pct=0.0,
                ),
                fsync_audit=False,
            )
            # 600000.SS and 600000.SZ remain distinct canonical symbols
            r_ss = gate.evaluate({
                "venue": "SSE", "symbol": "600000.SS", "asset_class": "equity", "side": "LONG",
                "entry_price": 10.0, "stop_price": 9.8, "notional": 100.0, "equity": 1000.0, "open_positions": [],
            })
            r_sz = gate.evaluate({
                "venue": "SZSE", "symbol": "600000.SZ", "asset_class": "equity", "side": "LONG",
                "entry_price": 10.0, "stop_price": 9.8, "notional": 100.0, "equity": 1000.0, "open_positions": [],
            })
            self.assertNotEqual(r_ss["instrument"], r_sz["instrument"])
            self.assertEqual(r_ss["symbol"], "600000.SS")
            self.assertEqual(r_sz["symbol"], "600000.SZ")

            # Barrick Gold (NYSE:GOLD) gets mining_equity, NOT metals!
            r_gold = gate.evaluate({
                "venue": "NYSE", "symbol": "GOLD", "asset_class": "equity", "side": "LONG",
                "entry_price": 18.0, "stop_price": 17.5, "notional": 100.0, "equity": 1000.0,
                "open_positions": [{"venue": "COMEX", "symbol": "GOLD", "net_notional": 100.0, "exchange_stop_price": 2600.0}],
            })
            self.assertEqual(r_gold["sector"], "mining_equity")
            self.assertTrue(r_gold["allow"], r_gold)

    def test_word_boundary_macro_regex_does_not_false_trigger_on_fedex(self):
        now = datetime.now(timezone.utc)
        provider_fedex = lambda: (
            {
                "captured_at": now.isoformat(),
                "reference_prices": {"AAPL": 100.0},
                "operator_summary": {"position_exposure": {"rows": []}, "account_balance": {"equity": 1000.0}},
                "catalyst_veto": {"active": {}},
            },
            {
                "checked_at": now.isoformat(),
                "events": [],
                "calendar": [{"title": "FEDEX Q3 Earnings Call", "scheduled_at": (now + timedelta(hours=1)).isoformat()}],
            },
        )
        provider_fed = lambda: (
            {
                "captured_at": now.isoformat(),
                "reference_prices": {"AAPL": 100.0},
                "operator_summary": {"position_exposure": {"rows": []}, "account_balance": {"equity": 1000.0}},
                "catalyst_veto": {"active": {}},
            },
            {
                "checked_at": now.isoformat(),
                "events": [],
                "calendar": [{"title": "Fed Chair Powell Press Conference", "scheduled_at": (now + timedelta(hours=1)).isoformat()}],
            },
        )
        with tempfile.TemporaryDirectory() as td:
            g_fedex = PreTradeRiskGate(data_dir=td, config=GateConfig(estimated_fee_bps=0, estimated_slippage_bps=0), context_provider=provider_fedex, fsync_audit=False)
            r_ok = g_fedex.evaluate({"symbol": "AAPL", "asset_class": "equity", "side": "LONG", "entry_price": 100.0, "stop_price": 98.0, "notional": 100.0})
            self.assertTrue(r_ok["allow"], r_ok)

            g_fed = PreTradeRiskGate(data_dir=td, config=GateConfig(estimated_fee_bps=0, estimated_slippage_bps=0), context_provider=provider_fed, fsync_audit=False)
            r_blk = g_fed.evaluate({"symbol": "AAPL", "asset_class": "equity", "side": "LONG", "entry_price": 100.0, "stop_price": 98.0, "notional": 100.0})
            self.assertFalse(r_blk["allow"])
            self.assertIn("FOMC_MACRO_BLACKOUT_ACTIVE", r_blk["blocked_by"])

    def test_split_status_vs_news_freshness_undated_and_future_skew(self):
        now = datetime.now(timezone.utc)
        # Fresh news + stale status (1 day old) -> MUST DENY!
        mixed = lambda: (
            {
                "captured_at": (now - timedelta(days=1)).isoformat(),
                "operator_summary": {"position_exposure": {"rows": []}, "account_balance": {"equity": 1000.0}},
                "catalyst_veto": {"active": {}},
            },
            {"checked_at": now.isoformat(), "calendar": [], "events": []},
        )
        # Missing timestamps -> MUST DENY!
        undated = lambda: (
            {"operator_summary": {"position_exposure": {"rows": []}, "account_balance": {"equity": 1000.0}}, "catalyst_veto": {"active": {}}},
            {"calendar": [], "events": []},
        )
        with tempfile.TemporaryDirectory() as td:
            g1 = PreTradeRiskGate(data_dir=td, context_provider=mixed, fsync_audit=False)
            r1 = g1.evaluate({"symbol": "BTC", "side": "LONG", "entry_price": 100.0, "stop_price": 98.0, "notional": 100.0})
            self.assertFalse(r1["allow"])
            self.assertIn("ACCOUNT_CONTEXT_STALE_FAIL_CLOSED", r1["blocked_by"])

            g2 = PreTradeRiskGate(data_dir=td, context_provider=undated, fsync_audit=False)
            r2 = g2.evaluate({"symbol": "BTC", "side": "LONG", "entry_price": 100.0, "stop_price": 98.0, "notional": 100.0})
            self.assertFalse(r2["allow"])
            self.assertIn("ACCOUNT_CONTEXT_TIMESTAMP_MISSING_FAIL_CLOSED", r2["blocked_by"])
            self.assertIn("MACRO_CONTEXT_TIMESTAMP_MISSING_FAIL_CLOSED", r2["blocked_by"])
            can = run_preflight_canary(g2)
            self.assertEqual(can["status"], "FAIL")

    def test_open_stop_requires_positive_and_direction_when_mark_present(self):
        with tempfile.TemporaryDirectory() as td:
            gate = PreTradeRiskGate(data_dir=td, config=GateConfig.standalone_rules_only(estimated_fee_bps=0, estimated_slippage_bps=0, max_price_deviation_pct=0), fsync_audit=False)
            for bad_row in (
                {"symbol": "ETH", "net_notional": 100.0, "exchange_stop_price": -1.0},
                {"symbol": "ETH", "net_notional": 100.0, "mark_price": 100.0, "exchange_stop_price": 5000.0},  # Missing direction when mark_price given!
                {"symbol": "ETH", "direction": "LONG", "net_notional": 100.0, "mark_price": 100.0, "exchange_stop_price": 105.0},
                {"symbol": "ETH", "direction": "SHORT", "net_notional": 100.0, "mark_price": 100.0, "exchange_stop_price": 95.0},
            ):
                res = gate.evaluate({
                    "symbol": "BTC", "side": "LONG", "entry_price": 100.0, "stop_price": 98.0,
                    "notional": 100.0, "equity": 1000.0, "open_positions": [bad_row],
                })
                self.assertFalse(res["allow"], f"Expected DENY for {bad_row}")
                self.assertIn("EXISTING_POSITION_UNPROTECTED", res["blocked_by"])

    def test_pluggable_custom_rule_and_entry_pause(self):
        with tempfile.TemporaryDirectory() as td:
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(estimated_fee_bps=0, estimated_slippage_bps=0, max_price_deviation_pct=0),
                extra_rules=[_BlockWeekendSymbolRule()],
                fsync_audit=False,
            )
            r_ban = gate.evaluate({
                "symbol": "BANNED", "side": "LONG", "entry_price": 100.0, "stop_price": 98.0,
                "notional": 100.0, "equity": 1000.0, "open_positions": [],
            })
            self.assertFalse(r_ban["allow"])
            self.assertIn("CUSTOM_SYMBOL_BANNED", r_ban["blocked_by"])

            write_entry_pause(paused=True, reason="Holiday", hours=2.0, data_dir=td)
            r_ep = gate.evaluate({
                "symbol": "BTC", "side": "LONG", "entry_price": 100.0, "stop_price": 98.0,
                "notional": 100.0, "equity": 1000.0, "open_positions": [],
            })
            self.assertFalse(r_ep["allow"])
            self.assertIn("ENTRY_PAUSE_ACTIVE", r_ep["blocked_by"])


if __name__ == "__main__":
    unittest.main()
