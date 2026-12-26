"""End-to-end tests for all honest read-only broker reconcilers (Binance USD-M, Bybit V5, IBKR, MT5)."""
from __future__ import annotations

from datetime import datetime, timezone
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from adapters._common import atomic_write_snapshot
from adapters.binance_usdm_readonly import build_context_snapshot as build_binance
from adapters.bybit_v5_readonly import build_context_snapshot as build_bybit
from adapters.ibkr_readonly import build_context_snapshot as build_ibkr
from adapters.mt5_readonly import build_context_snapshot as build_mt5
from atlas_risk_guard import GateConfig, PreTradeRiskGate, make_json_file_context_provider


class TestReadOnlyAdapters(unittest.TestCase):
    def test_binance_usdm_full_vs_partial_stop_and_honest_null_news(self):
        now = datetime.now(timezone.utc)
        now_ms = int(now.timestamp() * 1000)

        # Protected account: full closePosition stop -> ALLOW in standalone_rules_only, DENY on news in full mode
        snap_ok = build_binance(
            {"totalMarginBalance": "20000.0", "updateTime": now_ms},
            [{"symbol": "BTCUSDT", "positionAmt": "0.1", "markPrice": "94000.0", "notional": "9400.0"}],
            [{"symbol": "BTCUSDT", "type": "STOP_MARKET", "side": "SELL", "closePosition": True, "stopPrice": "91000.0", "origQty": "0", "executedQty": "0"}],
            premium_index=[{"symbol": "ETHUSDT", "markPrice": "3200.0"}],
            server_time_ms=now_ms,
        )
        self.assertIsNone(snap_ok["news"])

        with tempfile.TemporaryDirectory() as td:
            ctx_file = pathlib.Path(td) / "binance_ctx.json"
            atomic_write_snapshot(ctx_file, snap_ok)
            provider = make_json_file_context_provider(ctx_file)

            g_standalone = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(base_ccy="USDT", estimated_fee_bps=0, estimated_slippage_bps=0),
                context_provider=provider,
                fsync_audit=False,
            )
            r_allow = g_standalone.evaluate({
                "venue": "BINANCE", "symbol": "ETH/USDT", "asset_class": "crypto", "side": "LONG",
                "entry_price": 3200.0, "stop_price": 3100.0, "notional": 1000.0,
            }, now=now)
            self.assertTrue(r_allow["allow"], r_allow)

            # Full 14-rule mode MUST fail closed because adapter honestly emits news=None!
            g_full = PreTradeRiskGate(data_dir=td, config=GateConfig(base_ccy="USDT"), context_provider=provider, fsync_audit=False)
            r_news_deny = g_full.evaluate({
                "venue": "BINANCE", "symbol": "ETH/USDT", "asset_class": "crypto", "side": "LONG",
                "entry_price": 3200.0, "stop_price": 3100.0, "notional": 1000.0,
            }, now=now)
            self.assertFalse(r_news_deny["allow"])
            self.assertIn("MACRO_CONTEXT_UNAVAILABLE_FAIL_CLOSED", r_news_deny["blocked_by"])

        # Partial stop (0.02 out of 0.10) -> EXISTING_POSITION_UNPROTECTED!
        snap_partial = build_binance(
            {"totalMarginBalance": "20000.0", "updateTime": now_ms},
            [{"symbol": "BTCUSDT", "positionAmt": "0.1", "markPrice": "94000.0", "notional": "9400.0"}],
            [{"symbol": "BTCUSDT", "type": "STOP_MARKET", "side": "SELL", "reduceOnly": True, "stopPrice": "91000.0", "origQty": "0.02", "executedQty": "0"}],
            premium_index=[{"symbol": "ETHUSDT", "markPrice": "3200.0"}],
            server_time_ms=now_ms,
        )
        with tempfile.TemporaryDirectory() as td:
            g = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(base_ccy="USDT"),
                context_provider=lambda: (snap_partial["status"], {}),
                fsync_audit=False,
            )
            r_deny = g.evaluate({
                "venue": "BINANCE", "symbol": "ETH/USDT", "asset_class": "crypto", "side": "LONG",
                "entry_price": 3200.0, "stop_price": 3100.0, "notional": 1000.0,
            }, now=now)
            self.assertFalse(r_deny["allow"])
            self.assertIn("EXISTING_POSITION_UNPROTECTED", r_deny["blocked_by"])

    def test_bybit_v5_native_full_stop_and_partial_conditional_stop(self):
        now = datetime.now(timezone.utc)
        now_ms = int(now.timestamp() * 1000)
        snap = build_bybit(
            {"time": now_ms, "result": {"list": [{"totalEquity": "20000.0"}]}},
            {
                "time": now_ms,
                "result": {
                    "list": [
                        {"symbol": "BTCUSDT", "side": "Buy", "size": "0.1", "markPrice": "94000", "positionValue": "9400", "stopLoss": "91000", "tpslMode": "Full"},
                        {"symbol": "SOLUSDT", "side": "Sell", "size": "10", "markPrice": "200", "positionValue": "2000", "stopLoss": "", "tpslMode": "Partial"},
                    ]
                },
            },
            {
                "time": now_ms,
                "result": {
                    "list": [
                        {"symbol": "SOLUSDT", "side": "Buy", "stopOrderType": "StopLoss", "reduceOnly": True, "triggerPrice": "210", "leavesQty": "5"},
                    ]
                },
            },
            tickers_resp={"result": {"list": [{"symbol": "ETHUSDT", "markPrice": "3200"}]}},
        )
        rows = snap["status"]["operator_summary"]["position_exposure"]["rows"]
        self.assertEqual(rows[0]["exchange_stop_price"], 91000.0)
        self.assertIsNone(rows[1]["exchange_stop_price"])
        self.assertEqual(rows[1]["stop_coverage_ratio"], 0.5)
        self.assertIsNone(snap["news"])

    def test_ibkr_and_mt5_reconcilers_emit_specs_and_enforce_full_stop(self):
        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()

        ib_snap = build_ibkr(
            equity=50000.0,
            currency="USD",
            positions_raw=[
                {"symbol": "MNQ", "exchange": "CME", "position": 1, "multiplier": 2.0, "currency": "USD", "marketPrice": 21000.0},
            ],
            open_orders_raw=[
                {"symbol": "MNQ", "exchange": "CME", "orderType": "STP", "action": "SELL", "auxPrice": 20800.0, "remaining": 1, "status": "Submitted"},
            ],
            captured_at=now_iso,
            reference_prices_extra={"CME:MES": 6000.0},
        )
        self.assertIsNone(ib_snap["news"])
        self.assertEqual(ib_snap["status"]["instrument_specs"]["CME:MNQ"]["contract_multiplier"], 2.0)

        with tempfile.TemporaryDirectory() as td:
            g_ib = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(
                    base_ccy="USD",
                    instrument_specs={"CME:MES": {"contract_multiplier": 5.0, "quote_ccy": "USD"}},
                    estimated_fee_bps=0,
                    estimated_slippage_bps=0,
                ),
                context_provider=lambda: (ib_snap["status"], {}),
                fsync_audit=False,
            )
            r_ib = g_ib.evaluate({
                "venue": "CME", "symbol": "MES", "asset_class": "futures", "side": "LONG",
                "entry_price": 6000.0, "stop_price": 5940.0, "quantity": 1,
            }, now=now)
            self.assertTrue(r_ib["allow"], r_ib)

        mt5_snap = build_mt5(
            equity=100000.0,
            currency="USD",
            positions_raw=[
                {"ticket": 1, "symbol": "XAUUSD", "type": 0, "volume": 0.5, "price_current": 2650.0, "sl": 2620.0, "contract_size": 100.0, "currency_profit": "USD"},
                {"ticket": 2, "symbol": "EURUSD", "type": 1, "volume": 1.0, "price_current": 1.0800, "sl": 0.0, "contract_size": 100000.0, "currency_profit": "USD"},
            ],
            captured_at=now_iso,
        )
        rows_mt5 = mt5_snap["status"]["operator_summary"]["position_exposure"]["rows"]
        self.assertEqual(rows_mt5[0]["exchange_stop_price"], 2620.0)
        self.assertIsNone(rows_mt5[1]["exchange_stop_price"])
        self.assertIsNone(mt5_snap["news"])

    def test_alpaca_readonly_reconciler_full_bracket_vs_partial_stop(self):
        from adapters.alpaca_readonly import build_context_snapshot as build_alpaca

        now_iso = datetime.now(timezone.utc).isoformat()
        snap = build_alpaca(
            account_info={"equity": "25000.00", "currency": "USD"},
            positions_raw=[
                {"symbol": "NVDA", "asset_class": "us_equity", "qty": "10", "side": "long", "current_price": "140.00", "market_value": "1400.00"},
                {"symbol": "AAPL", "asset_class": "us_equity", "qty": "10", "side": "long", "current_price": "220.00", "market_value": "2200.00"},
            ],
            open_orders=[
                {"symbol": "NVDA", "status": "accepted", "type": "limit", "side": "buy", "legs": [
                    {"symbol": "NVDA", "status": "held", "type": "stop", "side": "sell", "qty": "10", "filled_qty": "0", "stop_price": "134.00"},
                ]},
                {"symbol": "AAPL", "status": "new", "type": "stop", "side": "sell", "qty": "4", "filled_qty": "0", "stop_price": "210.00"},
            ],
            clock_info={"timestamp": now_iso},
        )
        rows = {r["symbol"]: r for r in snap["status"]["operator_summary"]["position_exposure"]["rows"]}
        self.assertIsNone(snap["news"])
        self.assertEqual(rows["NVDA"]["exchange_stop_price"], 134.0)
        self.assertIsNone(rows["AAPL"]["exchange_stop_price"])
        self.assertEqual(snap["status"]["reference_prices"]["ALPACA:NVDA"], 140.0)


if __name__ == "__main__":
    unittest.main()
