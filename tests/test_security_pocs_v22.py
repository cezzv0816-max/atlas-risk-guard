"""Adversarial PoC Regression Suite (v2.2.0) — Verifies Complete Mathematical & State-Machine Closure.

Covers every remaining finding from the v2.1.0 Audit-R2 security reviews:
  13. Audit-R2 Path A: foreign `quote_ccy="CNY"` on unspecified instrument (`gate_config_v2.json` SOL/ETH) -> DENIED
  14. Audit-R2 Path B: spoofed `ccy="USD"` on `base_ccy="CNY"` account -> DENIED (`ACCOUNT_CCY_MISMATCH_FAIL_CLOSED`)
  15. Audit-R2 #1: sequential, mixed-unit (qty + notional), & 16-thread concurrent `reduce_only` exits
      NEVER over-close or flip open position (`kind="REDUCE_ONLY"` reservation deduction + idempotency)
  16. Audit-R2 #2a: dedicated `reduce_only` rate limit stops runaway exit spam WITHOUT letting entry rate limits trap exits
  17. Audit-R2 #2b: unverifiable `reduce_only` size (position has `net_notional` only, request sends `quantity` only) -> DENIED
  18. Audit-R2 #2c: fat-finger limit exit (`entry_price=100` vs `mark=94000`) -> DENIED (`PRICE_DEVIATION_EXCEEDS_LIMIT`)
  19. Audit-R2 #3: confirmed `FILLED_PENDING_SNAPSHOT` reservations do NOT silently vanish past TTL; flag `snapshot_overdue`
      in `/health` & `/metrics` until broker snapshot catches up (`captured_at >= confirmed_at`) or operator releases
  20. Audit-R2 #4a: multi-asset `_live_equity` prefers summary total & matches authoritative `base_ccy` (never dust/wrong ccy)
  21. Audit-R2 #4b: HTTP `@atlas_guard` forwards `quote_ccy` identically to in-process mode
  22. `kind="REDUCE_ONLY"` exit reservations do NOT consume entry slots or inflate entry leverage
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import pathlib
import sys
import tempfile
import threading
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from atlas_risk_guard import (
    GateConfig,
    PreTradeRiskGate,
    RiskGateDenied,
    atlas_guard,
    create_production_server,
)


class TestSecurityPocsV22(unittest.TestCase):
    def test_poc13_quote_ccy_spoofing_on_unspecified_instrument_blocked(self):
        # Load actual repository examples/gate_config_v2.json (contains CNY/USD=0.14; BINANCE:ETH has no quote_ccy spec)
        cfg = GateConfig.from_file_fail_closed(ROOT / "examples" / "gate_config_v2.json")
        self.assertIsNone(cfg.config_error, cfg.config_error)
        now = datetime.now(timezone.utc)
        with tempfile.TemporaryDirectory() as td:
            gate = PreTradeRiskGate(
                data_dir=td,
                config=cfg,
                context_provider=lambda: (
                    {
                        "captured_at": now.isoformat(),
                        "reference_prices": {"BINANCE:ETH": 3000.0, "BINANCE:SOL": 200.0},
                        "operator_summary": {
                            "account_balance": {"equity": 1000.0, "currency": "USD"},
                            "position_exposure": {"rows": []},
                        },
                        "catalyst_veto": {"active": {}},
                    },
                    {"checked_at": now.isoformat(), "calendar": [], "events": []},
                ),
                fsync_audit=False,
            )
            # Audit-R2 Path A1: specified instrument (BINANCE:ETH quote_ccy=USD) spoofed as CNY -> QUOTE_CCY_MISMATCH_FAIL_CLOSED!
            r_eth = gate.evaluate({
                "venue": "BINANCE", "symbol": "ETH", "asset_class": "crypto", "side": "LONG",
                "entry_price": 3000.0, "stop_price": 2985.0, "notional": 8000.0, "quote_ccy": "CNY",
            }, now=now)
            self.assertFalse(r_eth["allow"])
            self.assertIn("QUOTE_CCY_MISMATCH_FAIL_CLOSED", r_eth["blocked_by"])

            # Audit-R2 Path A2: unspecified instrument (BINANCE:SOL not in instrument_specs) spoofed as CNY -> INSTRUMENT_QUOTE_CCY_UNSPECIFIED_FAIL_CLOSED!
            r_sol = gate.evaluate({
                "venue": "BINANCE", "symbol": "SOL", "asset_class": "crypto", "side": "LONG",
                "entry_price": 200.0, "stop_price": 199.0, "notional": 8000.0, "quote_ccy": "CNY",
            }, now=now)
            self.assertFalse(r_sol["allow"])
            self.assertIn("INSTRUMENT_QUOTE_CCY_UNSPECIFIED_FAIL_CLOSED", r_sol["blocked_by"])

    def test_poc14_account_ccy_spoofing_blocked(self):
        now = datetime.now(timezone.utc)
        with tempfile.TemporaryDirectory() as td:
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(
                    base_ccy="CNY",
                    fx_rates={"USD/CNY": 7.2},
                    instrument_specs={"BINANCE:BTC": {"quote_ccy": "USD"}},
                    estimated_fee_bps=0.0,
                    estimated_slippage_bps=0.0,
                ),
                context_provider=lambda: (
                    {
                        "captured_at": now.isoformat(),
                        "reference_prices": {"BINANCE:BTC": 100.0},
                        "operator_summary": {
                            "account_balance": {"equity": 10000.0, "currency": "CNY"},
                            "position_exposure": {"rows": []},
                        },
                    },
                    {},
                ),
                fsync_audit=False,
            )
            # Audit-R2 Path B: 5,000 USD (= 36,000 CNY = 3.6x leverage!) tries to pass ccy="USD" so FX collapses to 1.0 -> DENIED!
            r = gate.evaluate({
                "venue": "BINANCE", "symbol": "BTC", "asset_class": "crypto", "side": "LONG",
                "entry_price": 100.0, "stop_price": 99.9, "notional": 5000.0, "ccy": "USD",
            }, now=now)
            self.assertFalse(r["allow"])
            self.assertIn("ACCOUNT_CCY_MISMATCH_FAIL_CLOSED", r["blocked_by"])
            self.assertEqual(r["ccy"], "CNY")

    def test_poc15_reduce_only_reservations_stop_repeated_mixed_and_concurrent_over_close(self):
        now = datetime.now(timezone.utc)
        open_eth = [{
            "venue": "HYPERLIQUID", "symbol": "ETH", "direction": "LONG",
            "signed_quantity": "1.0", "mark_price": "3250.0", "net_notional": "3250.0",
            "exchange_stop_price": 3100.0,
        }]
        with tempfile.TemporaryDirectory() as td:
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(
                    max_price_deviation_pct=0.0, max_orders_per_minute=100,
                    estimated_fee_bps=0.0, estimated_slippage_bps=0.0,
                ),
                fsync_audit=False,
            )
            # Audit-R2 #1: 3 sequential sells against 1.0 ETH (2 qty-based + 1 notional-only!) -> ONLY 1st ALLOWED!
            r1 = gate.evaluate({
                "account_id": "a1", "client_order_id": "exit-1", "venue": "HYPERLIQUID", "symbol": "ETH",
                "side": "SHORT", "reduce_only": True, "quantity": 1.0, "open_positions": open_eth,
            }, now=now)
            self.assertTrue(r1["allow"], r1)
            self.assertEqual(r1["reservation"]["kind"], "REDUCE_ONLY")

            # Exact retry of exit-1 returns IDEMPOTENT_ALLOW without double-deducting!
            r1_retry = gate.evaluate({
                "account_id": "a1", "client_order_id": "exit-1", "venue": "HYPERLIQUID", "symbol": "ETH",
                "side": "SHORT", "reduce_only": True, "quantity": 1.0, "open_positions": open_eth,
            }, now=now)
            self.assertEqual(r1_retry["decision"], "IDEMPOTENT_ALLOW")

            r2 = gate.evaluate({
                "account_id": "a1", "client_order_id": "exit-2", "venue": "HYPERLIQUID", "symbol": "ETH",
                "side": "SHORT", "reduce_only": True, "quantity": 1.0, "open_positions": open_eth,
            }, now=now)
            self.assertFalse(r2["allow"])
            self.assertIn("REDUCE_ONLY_EXCEEDS_OPEN_POSITION", r2["blocked_by"])

            # Mixed-unit notional-only sell of 3250 -> STILL BLOCKED because qty=1.0 reserved 3250 notional!
            r3 = gate.evaluate({
                "account_id": "a1", "client_order_id": "exit-3", "venue": "HYPERLIQUID", "symbol": "ETH",
                "side": "SHORT", "reduce_only": True, "notional": 3250.0, "open_positions": open_eth,
            }, now=now)
            self.assertFalse(r3["allow"])
            self.assertIn("REDUCE_ONLY_EXCEEDS_OPEN_POSITION", r3["blocked_by"])

        # 16-thread concurrent reduce_only: 0.4 ETH per thread against 1.0 ETH -> AT MOST 2 ALLOWED (0.8 <= 1.0)!
        with tempfile.TemporaryDirectory() as td:
            gate_conc = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(
                    max_price_deviation_pct=0.0, max_orders_per_minute=100,
                    estimated_fee_bps=0.0, estimated_slippage_bps=0.0,
                ),
                fsync_audit=False,
            )

            def _fire(i: int) -> dict:
                return gate_conc.evaluate({
                    "account_id": "race-exit", "client_order_id": f"ex-{i}",
                    "venue": "HYPERLIQUID", "symbol": "ETH", "side": "SHORT",
                    "reduce_only": True, "quantity": 0.4, "open_positions": open_eth,
                })

            with ThreadPoolExecutor(max_workers=16) as pool:
                results = list(pool.map(_fire, range(16)))
            allows = [x for x in results if x["allow"]]
            self.assertEqual(len(allows), 2, f"Concurrent reduce_only over-closed! allows={len(allows)}")

    def test_poc16_reduce_only_rate_limit_independent_of_entry_rate_limit(self):
        open_btc = [{
            "venue": "BINANCE", "symbol": "BTC", "direction": "LONG",
            "signed_quantity": 1.0, "mark_price": 94000.0, "net_notional": 94000.0,
            "exchange_stop_price": 90000.0,
        }]
        with tempfile.TemporaryDirectory() as td:
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(
                    max_orders_per_minute=1,
                    max_reduce_orders_per_minute=2,
                    max_price_deviation_pct=0.0,
                    estimated_fee_bps=0.0,
                    estimated_slippage_bps=0.0,
                ),
                fsync_audit=False,
            )
            # Exhaust entry rate limit (1/1) on ETH
            self.assertTrue(gate.evaluate({
                "account_id": "rl-1", "strategy_id": "s1", "venue": "BINANCE", "symbol": "ETH", "side": "LONG",
                "entry_price": 3000.0, "stop_price": 2950.0, "notional": 100.0, "equity": 100000.0,
                "open_positions": open_btc,
            })["allow"])
            # Legitimate reduce_only exit is NOT blocked by entry rate limit, AND is rate-limited at 2/min itself!
            ex = {
                "account_id": "rl-1", "strategy_id": "s1", "venue": "BINANCE", "symbol": "BTC",
                "side": "SHORT", "reduce_only": True, "quantity": 0.1, "open_positions": open_btc,
            }
            self.assertTrue(gate.evaluate({**ex, "client_order_id": "rx-1"})["allow"])
            self.assertTrue(gate.evaluate({**ex, "client_order_id": "rx-2"})["allow"])
            r3 = gate.evaluate({**ex, "client_order_id": "rx-3"})
            self.assertFalse(r3["allow"])
            self.assertIn("REDUCE_ONLY_RATE_LIMIT_EXCEEDED", r3["blocked_by"])

    def test_poc17_reduce_only_unverifiable_size_fails_closed(self):
        # Audit-R2 #2b: position has net_notional=100 only (no quantity), request passes quantity=999999 (no notional/entry)
        with tempfile.TemporaryDirectory() as td:
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(max_price_deviation_pct=0.0),
                fsync_audit=False,
            )
            r = gate.evaluate({
                "symbol": "BTC", "side": "SHORT", "reduce_only": True, "quantity": 999999.0,
                "open_positions": [{"symbol": "BTC", "direction": "LONG", "net_notional": 100.0}],
            })
            self.assertFalse(r["allow"])
            self.assertIn("REDUCE_ONLY_SIZE_UNVERIFIABLE_FAIL_CLOSED", r["blocked_by"])

    def test_poc18_reduce_only_limit_exit_enforces_price_deviation(self):
        # Audit-R2 #2c: authoritative BTC=94,000, limit exit at entry_price=100.0 (-99.9%) -> BLOCKED!
        now = datetime.now(timezone.utc)
        with tempfile.TemporaryDirectory() as td:
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(max_price_deviation_pct=3.0),
                context_provider=lambda: (
                    {
                        "captured_at": now.isoformat(),
                        "reference_prices": {"BINANCE:BTC": 94000.0},
                        "operator_summary": {
                            "account_balance": {"equity": 100000.0, "currency": "USD"},
                            "position_exposure": {
                                "rows": [{
                                    "venue": "BINANCE", "symbol": "BTC", "direction": "LONG",
                                    "signed_quantity": 1.0, "mark_price": 94000.0, "net_notional": 94000.0,
                                    "exchange_stop_price": 90000.0,
                                }]
                            },
                        },
                    },
                    {},
                ),
                fsync_audit=False,
            )
            r_fat = gate.evaluate({
                "venue": "BINANCE", "symbol": "BTC", "side": "SHORT", "reduce_only": True,
                "quantity": 0.5, "entry_price": 100.0,
            }, now=now)
            self.assertFalse(r_fat["allow"])
            self.assertIn("PRICE_DEVIATION_EXCEEDS_LIMIT", r_fat["blocked_by"])

            # Legitimate limit exit near mark (93,900) -> ALLOW!
            r_ok = gate.evaluate({
                "venue": "BINANCE", "symbol": "BTC", "side": "SHORT", "reduce_only": True,
                "quantity": 0.5, "entry_price": 93900.0,
            }, now=now)
            self.assertTrue(r_ok["allow"], r_ok)

    def test_poc19_confirmed_reservation_never_silently_expires_on_ttl_and_flags_overdue(self):
        # Audit-R2 #3: confirmed reservation stays held past 120s TTL until broker snapshot catches up or operator releases!
        t0 = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)
        snap = {"captured_at": t0.isoformat(), "positions": []}
        with tempfile.TemporaryDirectory() as td:
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(
                    max_open_positions=1, max_other_sector_positions=1,
                    reservation_ttl_seconds=120.0, max_price_deviation_pct=0.0,
                    estimated_fee_bps=0.0, estimated_slippage_bps=0.0,
                ),
                context_provider=lambda: (
                    {
                        "captured_at": snap["captured_at"],
                        "operator_summary": {
                            "account_balance": {"equity": 1000.0, "currency": "USD"},
                            "position_exposure": {"rows": list(snap["positions"])},
                        },
                    },
                    {},
                ),
                fsync_audit=False,
            )
            r1 = gate.evaluate({
                "account_id": "a1", "client_order_id": "c1", "symbol": "BTC", "side": "LONG",
                "entry_price": 100.0, "stop_price": 99.0, "notional": 100.0,
            }, now=t0)
            self.assertTrue(r1["allow"])
            rid = r1["reservation"]["reservation_id"]

            t_conf = t0 + timedelta(seconds=5)
            gate.confirm_reservation(rid, account_id="a1", now=t_conf)

            # 300s later (> 120s TTL!), NO fresh snapshot arrived -> MUST STILL BLOCK 2nd order & flag snapshot_overdue!
            t_late = t_conf + timedelta(seconds=300)
            r2 = gate.evaluate({
                "account_id": "a1", "client_order_id": "c2", "symbol": "ETH", "side": "LONG",
                "entry_price": 100.0, "stop_price": 99.0, "notional": 100.0,
            }, now=t_late)
            self.assertFalse(r2["allow"])
            self.assertIn("POSITION_SLOT_FULL", r2["blocked_by"])
            active_late = gate.active_reservations(account_id="a1", now=t_late)
            self.assertEqual(len(active_late), 1)
            self.assertTrue(active_late[0]["snapshot_overdue"])
            self.assertIn("atlas_gate_overdue_confirmed_reservations", gate.prometheus_metrics())

            # Fresh snapshot catches up past t_conf -> confirmed reservation settles cleanly!
            snap["captured_at"] = (t_conf + timedelta(seconds=10)).isoformat()
            snap["positions"] = []  # e.g. closed in meantime
            r3 = gate.evaluate({
                "account_id": "a1", "client_order_id": "c3", "symbol": "ETH", "side": "LONG",
                "entry_price": 100.0, "stop_price": 99.0, "notional": 100.0,
            }, now=t_late + timedelta(seconds=1))
            self.assertTrue(r3["allow"], r3)

    def test_poc20_live_equity_prefers_summary_and_matches_base_ccy(self):
        # Audit-R2 #4a: dust USDC=10 in assets[0] must NOT shadow total_wallet_balance=50010!
        st_unified = {
            "operator_summary": {
                "account_balance": {
                    "currency": "USD",
                    "total_wallet_balance": 50010.0,
                    "assets": [
                        {"asset": "USDC", "marginBalance": "10.0"},
                        {"asset": "USDT", "marginBalance": "50000.0"},
                    ],
                }
            }
        }
        eq, ccy = PreTradeRiskGate._live_equity(st_unified, base_ccy="USD")
        self.assertAlmostEqual(eq or 0.0, 50010.0, places=2)
        self.assertEqual(ccy, "USD")

        # When summary missing on EUR account, must skip CNY dust and pick EUR asset!
        st_eur = {
            "operator_summary": {
                "account_balance": {
                    "assets": [
                        {"asset": "CNY", "walletBalance": "999999.0"},
                        {"asset": "EUR", "walletBalance": "25000.0"},
                    ]
                }
            }
        }
        eq_eur, ccy_eur = PreTradeRiskGate._live_equity(st_eur, base_ccy="EUR")
        self.assertAlmostEqual(eq_eur or 0.0, 25000.0, places=2)
        self.assertEqual(ccy_eur, "EUR")

    def test_poc21_http_decorator_forwards_quote_ccy(self):
        # Audit-R2 #4b: HTTP @atlas_guard must pass quote_ccy just like in-process mode
        with tempfile.TemporaryDirectory() as td:
            srv = create_production_server(
                host="127.0.0.1", port=0, data_dir=td,
                config=GateConfig.standalone_rules_only(
                    base_ccy="USD", fx_rates={"CNY/USD": 0.14},
                    max_price_deviation_pct=0.0, estimated_fee_bps=0.0, estimated_slippage_bps=0.0,
                ),
                api_token="t-tok", operator_token="o-tok",
            )
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            try:
                @atlas_guard(url=base, api_token="t-tok", raise_on_deny=True)
                def send_order(symbol, side, entry_price, stop_price, notional, equity, open_positions, quote_ccy=None):
                    return {"sent": True}

                with self.assertRaises(RiskGateDenied) as cm:
                    send_order("ETH", "LONG", 3000.0, 2985.0, 100.0, 1000.0, [], quote_ccy="CNY")
                self.assertIn("INSTRUMENT_QUOTE_CCY_UNSPECIFIED_FAIL_CLOSED", cm.exception.verdict["blocked_by"])
            finally:
                srv.shutdown()
                srv.server_close()

    def test_poc22_reduce_only_reservation_does_not_block_unrelated_entry(self):
        open_eth = [{
            "venue": "BINANCE", "symbol": "ETH", "direction": "LONG",
            "signed_quantity": 1.0, "mark_price": 3000.0, "net_notional": 3000.0,
            "exchange_stop_price": 2800.0,
        }]
        with tempfile.TemporaryDirectory() as td:
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(
                    max_open_positions=2, max_other_sector_positions=2,
                    max_total_leverage=3.0, max_price_deviation_pct=0.0,
                    estimated_fee_bps=0.0, estimated_slippage_bps=0.0,
                ),
                fsync_audit=False,
            )
            # Reserve a REDUCE_ONLY exit on ETH (should NOT eat slot 2/2 or add $3000 leverage!)
            r_ex = gate.evaluate({
                "account_id": "mix-1", "venue": "BINANCE", "symbol": "ETH", "side": "SHORT",
                "reduce_only": True, "quantity": 1.0, "open_positions": open_eth,
            })
            self.assertTrue(r_ex["allow"])
            # New BTC entry (slot 2/2, total leverage (3000+1000)/2000 = 2.0x <= 3.0x) MUST ALLOW!
            r_ent = gate.evaluate({
                "account_id": "mix-1", "venue": "BINANCE", "symbol": "BTC", "side": "LONG",
                "entry_price": 100.0, "stop_price": 99.0, "notional": 1000.0, "equity": 2000.0,
                "open_positions": open_eth,
            })
            self.assertTrue(r_ent["allow"], r_ent)


if __name__ == "__main__":
    unittest.main()
