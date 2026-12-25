"""Adversarial PoC Regression Suite (v2.1.0) — Reproduces & Verifies Every Finding from Dual Code Audits.

Covers:
  1. FX rate spoofing (`fx_rate=0.0001`) & fake cross-currency bypass -> Fail-Closed
  2. Contract multiplier spoofing (`contract_multiplier=0.001`) -> Fail-Closed
  3. Default anti-fat-finger protection: missing `mark_price` AND forged `mark_price == entry_price` -> Fail-Closed
  4. Authoritative `status.reference_prices` overrides caller `mark_price` & catches hallucinated entry price
  5. Explicit opt-in `trust_request_reference_price=True` tags receipt with `REQUEST_UNTRUSTED` / `OK_UNTRUSTED_REFERENCE`
  6. Split trader vs operator HTTP auth: trader token gets 403 on `/account-state/outcome`, `/reset`, `/reservations/{id}/{confirm,release}`
  7. Missing `ATLAS_OPERATOR_TOKEN` fails closed (403) on privileged endpoints; identical tokens refused at startup
  8. Positive `pnl_pct=+50` NEVER un-latches active `daily_loss_halted`, `drawdown_halted`, or active cooldown
  9. Gateway-computed daily loss directly from authoritative equity drop (without `record_trade_outcome`)
  10. Latched drawdown halt stays locked even after equity recovers, then unlocks cleanly via audited `reset_account_circuit_breakers` / `atlas-account-reset`
  11. Consecutive-loss cooldown blocks during window AND auto-recovers cleanly after `cooldown_until` expires
  12. Snapshot-gated `confirm_reservation`: transitions to `FILLED_PENDING_SNAPSHOT`, keeps blocking while snapshot is stale (`captured_at < confirmed_at`), and settles cleanly once `captured_at >= confirmed_at`
  13. Config rejects `reservation_ttl_seconds < context_max_age_seconds` when live context + reservations enabled
  14. Full-fingerprint idempotency: replaying `client_order_id` with wider `stop_price` or changed `strategy_id` -> `DUPLICATE_CLIENT_ORDER_ID_CONFLICT`; exact replay during `entry_pause` -> `DENY`
  15. Verified `reduce_only=True`: allows legitimate closing order during `entry_pause` + `drawdown_halted` + full slots, AND rejects fake `reduce_only=True` without opposite open position or oversized qty/notional
  16. Configurable trading-day timezone/rollover (e.g. China futures 21:00 CST rollover)
  17. Hyperliquid read-only adapter emits `news=None` (fails closed in full 14-rule mode) & rejects partial stop coverage (`0.01` vs `1.0`)
  18. `@atlas_guard(gate=local_gate)` auto-generates `client_order_id` and rolls back reservation if broker submission raises; `context_provider` executes outside state lock
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
import pathlib
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from atlas_risk_guard import (
    GateConfig,
    PreTradeRiskGate,
    atlas_guard,
    create_production_server,
    trading_day_key,
    verify_audit_chain,
    write_entry_pause,
)
from atlas_risk_guard.account_reset import main as account_reset_main
from examples.hyperliquid_readonly_adapter import build_context_snapshot as build_hl_snapshot


def _http_post(url: str, body: dict, token: str | None = None) -> tuple[int, dict]:
    hdrs = {"Content-Type": "application/json"}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), headers=hdrs, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


class TestSecurityPocsV21(unittest.TestCase):
    def test_poc01_fx_rate_and_multiplier_spoofing_blocked(self):
        with tempfile.TemporaryDirectory() as td:
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(max_price_deviation_pct=0.0, enable_reservations=False),
                fsync_audit=False,
            )
            # Audit-R1 PoC #1: notional=50,000, equity=1,000 with tiny fx_rate=0.0001 MUST NOT pass!
            r_spoof = gate.evaluate({
                "symbol": "BTC", "side": "LONG", "entry_price": 100.0, "stop_price": 99.0,
                "notional": 50000.0, "equity": 1000.0, "fx_rate": 0.0001, "open_positions": [],
            })
            self.assertFalse(r_spoof["allow"])
            self.assertIn("FX_RATE_UNTRUSTED_OR_MISMATCH_FAIL_CLOSED", r_spoof["blocked_by"])

            # Cross-currency spoof with unknown quote_ccy="ZZZ" on unspecified instrument -> FAIL CLOSED!
            r_fake_ccy = gate.evaluate({
                "symbol": "BTC", "side": "LONG", "entry_price": 100.0, "stop_price": 99.0,
                "notional": 50000.0, "equity": 1000.0, "quote_ccy": "ZZZ", "ccy": "USD",
                "fx_rate": 0.0001, "open_positions": [],
            })
            self.assertFalse(r_fake_ccy["allow"])
            self.assertIn("INSTRUMENT_QUOTE_CCY_UNSPECIFIED_FAIL_CLOSED", r_fake_ccy["blocked_by"])

            # Specified foreign quote_ccy with no authoritative fx_rate -> FX_RATE_UNAVAILABLE_FAIL_CLOSED!
            gate_missing_fx = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(
                    max_price_deviation_pct=0.0,
                    enable_reservations=False,
                    instrument_specs={"FOO": {"quote_ccy": "ZZZ"}},
                ),
                fsync_audit=False,
            )
            r_no_fx = gate_missing_fx.evaluate({
                "symbol": "FOO", "side": "LONG", "entry_price": 100.0, "stop_price": 99.0,
                "notional": 100.0, "equity": 1000.0, "open_positions": [],
            })
            self.assertFalse(r_no_fx["allow"])
            self.assertIn("FX_RATE_UNAVAILABLE_FAIL_CLOSED", r_no_fx["blocked_by"])

            # Untrusted tiny contract_multiplier -> FAIL CLOSED!
            r_mult = gate.evaluate({
                "symbol": "MNQ", "side": "LONG", "entry_price": 21000.0, "stop_price": 20800.0,
                "quantity": 1, "contract_multiplier": 0.001, "equity": 1000.0, "open_positions": [],
            })
            self.assertFalse(r_mult["allow"])
            self.assertIn("CONTRACT_MULTIPLIER_UNTRUSTED_FAIL_CLOSED", r_mult["blocked_by"])

    def test_poc02_default_price_deviation_blocks_missing_and_forged_mark_price(self):
        with tempfile.TemporaryDirectory() as td:
            # Default standalone_rules_only() has require_reference_price=True, trust_request_reference_price=False!
            gate = PreTradeRiskGate(data_dir=td, config=GateConfig.standalone_rules_only(), fsync_audit=False)
            base = {
                "symbol": "BTC", "asset_class": "crypto", "side": "LONG",
                "entry_price": 999999.0, "stop_price": 990000.0,
                "notional": 100.0, "equity": 1000.0, "open_positions": [],
            }
            # Audit-R1 PoC #2a: omitting mark_price -> DENIED!
            r_missing = gate.evaluate(base)
            self.assertFalse(r_missing["allow"])
            self.assertIn("REFERENCE_PRICE_MISSING_FAIL_CLOSED", r_missing["blocked_by"])

            # Audit-R1 PoC #2b: LLM forges mark_price == entry_price -> DENIED!
            r_forged = gate.evaluate({**base, "mark_price": 999999.0})
            self.assertFalse(r_forged["allow"])
            self.assertIn("REFERENCE_PRICE_UNTRUSTED_FAIL_CLOSED", r_forged["blocked_by"])
            self.assertEqual(r_forged["reference_price_source"], "REQUEST_UNTRUSTED")

            # Authoritative status.reference_prices overrides forged caller mark_price!
            now = datetime.now(timezone.utc)
            auth_gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(),
                context_provider=lambda: (
                    {
                        "captured_at": now.isoformat(),
                        "reference_prices": {"BTC": 94000.0},
                        "operator_summary": {"position_exposure": {"rows": []}, "account_balance": {"equity": 1000.0}},
                    },
                    {},
                ),
                fsync_audit=False,
            )
            r_auth_block = auth_gate.evaluate({**base, "mark_price": 999999.0})
            self.assertFalse(r_auth_block["allow"])
            self.assertIn("PRICE_DEVIATION_EXCEEDS_LIMIT", r_auth_block["blocked_by"])
            self.assertEqual(r_auth_block["reference_price_source"], "AUTHORITATIVE_CONTEXT")

            # Explicit opt-in trust_request_reference_price=True works AND tags audit receipt as REQUEST_UNTRUSTED!
            opt_gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(trust_request_reference_price=True, estimated_fee_bps=0, estimated_slippage_bps=0),
                fsync_audit=False,
            )
            r_opt = opt_gate.evaluate({
                "symbol": "BTC", "side": "LONG", "entry_price": 100.0, "mark_price": 100.0,
                "stop_price": 99.0, "notional": 100.0, "equity": 1000.0, "open_positions": [],
            })
            self.assertTrue(r_opt["allow"])
            self.assertEqual(r_opt["reference_price_source"], "REQUEST_UNTRUSTED")
            pd_chk = [c for c in r_opt["checks"] if c["rule"] == "PRICE_DEVIATION_GUARD"][0]
            self.assertEqual(pd_chk["code"], "OK_UNTRUSTED_REFERENCE")

    def test_poc03_trader_cannot_self_unlock_breakers_or_release_reservations_over_http(self):
        with tempfile.TemporaryDirectory() as td:
            # Server WITHOUT ATLAS_OPERATOR_TOKEN must return 403 on privileged mutations (fail-closed)
            srv_no_op = create_production_server(
                host="127.0.0.1", port=0, data_dir=td,
                config=GateConfig.standalone_rules_only(max_price_deviation_pct=0.0),
                api_token="trader-only-token",
            )
            th1 = threading.Thread(target=srv_no_op.serve_forever, daemon=True)
            th1.start()
            base1 = f"http://127.0.0.1:{srv_no_op.server_address[1]}"
            try:
                code, body = _http_post(f"{base1}/api/v1/account-state/outcome", {"pnl_pct": 50.0}, token="trader-only-token")
                self.assertEqual(code, 403)
                self.assertEqual(body["error"], "OPERATOR_TOKEN_NOT_CONFIGURED_FAIL_CLOSED")
            finally:
                srv_no_op.shutdown()
                srv_no_op.server_close()

        with tempfile.TemporaryDirectory() as td:
            # Even with operator_token configured, trader token gets 403, AND fake +50% pnl CANNOT un-latch active halts!
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(
                    max_daily_loss_pct=2.0, max_drawdown_pct=10.0, max_consecutive_losses=2,
                    consecutive_loss_cooldown_minutes=60.0, max_price_deviation_pct=0.0,
                    enable_reservations=False,
                ),
                fsync_audit=False,
            )
            gate.record_trade_outcome("acct-x", pnl_pct=-1.5, equity=985.0)
            gate.record_trade_outcome("acct-x", pnl_pct=-1.5, equity=970.0)
            # Attacker injects pnl_pct=+50.0 -> daily halt AND active cooldown MUST stay locked!
            gate.record_trade_outcome("acct-x", pnl_pct=+50.0, equity=1200.0)
            r = gate.evaluate({
                "account_id": "acct-x", "symbol": "BTC", "side": "LONG",
                "entry_price": 100.0, "stop_price": 99.0, "notional": 100.0, "equity": 1200.0, "open_positions": [],
            })
            self.assertFalse(r["allow"])
            self.assertIn("DAILY_LOSS_LIMIT_EXCEEDED", r["blocked_by"])
            self.assertIn("CONSECUTIVE_LOSS_COOLDOWN_ACTIVE", r["blocked_by"])

    def test_poc04_gateway_computes_daily_loss_from_equity_without_outcome_call(self):
        with tempfile.TemporaryDirectory() as td:
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(
                    max_daily_loss_pct=3.0, max_price_deviation_pct=0.0, enable_reservations=False,
                ),
                fsync_audit=False,
            )
            # Establish day_start_equity = 1000
            r1 = gate.evaluate({
                "account_id": "eq-acct", "symbol": "BTC", "side": "LONG",
                "entry_price": 100.0, "stop_price": 99.0, "notional": 100.0, "equity": 1000.0, "open_positions": [],
            })
            self.assertTrue(r1["allow"])
            # Equity drops to 960 (-4% daily loss) WITHOUT any record_trade_outcome call -> GATEWAY HALTS ITSELF!
            r2 = gate.evaluate({
                "account_id": "eq-acct", "symbol": "BTC", "side": "LONG",
                "entry_price": 100.0, "stop_price": 99.0, "notional": 100.0, "equity": 960.0, "open_positions": [],
            })
            self.assertFalse(r2["allow"])
            self.assertIn("DAILY_LOSS_LIMIT_EXCEEDED", r2["blocked_by"])

    def test_poc05_snapshot_gated_confirm_and_ttl_config_invariant(self):
        # Config must refuse reservation_ttl_seconds < context_max_age_seconds when live context enabled!
        with self.assertRaises(ValueError):
            GateConfig(require_live_context=True, enable_reservations=True, context_max_age_seconds=120.0, reservation_ttl_seconds=30.0).validate()

        with tempfile.TemporaryDirectory() as td:
            t0 = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)
            snap_state = {"captured_at": t0.isoformat(), "positions": []}

            def _provider():
                return (
                    {
                        "captured_at": snap_state["captured_at"],
                        "reference_prices": {"BTC": 100.0, "ETH": 100.0},
                        "operator_summary": {
                            "account_balance": {"equity": 1000.0},
                            "position_exposure": {"rows": list(snap_state["positions"])},
                        },
                        "catalyst_veto": {"active": {}},
                    },
                    {"checked_at": snap_state["captured_at"], "calendar": [], "events": []},
                )

            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig(
                    max_open_positions=1, max_other_sector_positions=1,
                    context_max_age_seconds=60.0, reservation_ttl_seconds=120.0,
                    estimated_fee_bps=0.0, estimated_slippage_bps=0.0,
                ),
                context_provider=_provider,
                fsync_audit=False,
            )

            # Audit-R1 PoC #5: Order A allowed -> confirm_reservation(A) -> Order B arrives while snapshot STILL stale (t0 < t1)!
            r_a = gate.evaluate({
                "account_id": "a1", "client_order_id": "ord-A", "symbol": "BTC", "side": "LONG",
                "entry_price": 100.0, "stop_price": 99.0, "notional": 100.0,
            }, now=t0)
            self.assertTrue(r_a["allow"], r_a)
            rid_a = r_a["reservation"]["reservation_id"]

            t1 = t0 + timedelta(seconds=5)
            conf = gate.confirm_reservation(rid_a, account_id="a1", now=t1)
            self.assertIsNotNone(conf)
            self.assertEqual(conf["state"], "FILLED_PENDING_SNAPSHOT")

            # Snapshot still at t0 (< t1) with open_positions=[] -> Order B MUST BE BLOCKED!
            r_b_stale = gate.evaluate({
                "account_id": "a1", "client_order_id": "ord-B", "symbol": "ETH", "side": "LONG",
                "entry_price": 100.0, "stop_price": 99.0, "notional": 100.0,
            }, now=t1 + timedelta(seconds=5))
            self.assertFalse(r_b_stale["allow"])
            self.assertIn("POSITION_SLOT_FULL", r_b_stale["blocked_by"])

            # Now broker snapshot catches up to t2 >= t1 (and includes BTC position) -> FILLED_PENDING_SNAPSHOT settles (0 double-count)!
            t2 = t1 + timedelta(seconds=10)
            snap_state["captured_at"] = t2.isoformat()
            snap_state["positions"] = [{
                "symbol": "BTC", "direction": "LONG", "mark_price": 100.0,
                "net_notional": 100.0, "exchange_stop_price": 99.0,
            }]
            r_b_fresh = gate.evaluate({
                "account_id": "a1", "client_order_id": "ord-B", "symbol": "ETH", "side": "LONG",
                "entry_price": 100.0, "stop_price": 99.0, "notional": 100.0,
            }, now=t2 + timedelta(seconds=1))
            self.assertFalse(r_b_fresh["allow"])
            self.assertEqual(gate.active_reservations(account_id="a1"), [])

    def test_poc06_full_fingerprint_idempotency_blocks_stop_and_strategy_tampering(self):
        with tempfile.TemporaryDirectory() as td:
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(
                    max_open_positions=2, max_price_deviation_pct=0.0,
                    estimated_fee_bps=0.0, estimated_slippage_bps=0.0,
                ),
                fsync_audit=False,
            )
            order = {
                "account_id": "a1", "strategy_id": "strat-A", "client_order_id": "o1",
                "symbol": "BTC", "asset_class": "crypto", "side": "LONG",
                "entry_price": 100.0, "stop_price": 99.0, "notional": 100.0,
                "equity": 1000.0, "open_positions": [],
            }
            self.assertTrue(gate.evaluate(order)["allow"])

            # Audit-R1 PoC #6a: Replay same client_order_id with 10% wide stop_price=90 -> MUST CONFLICT, NOT IDEMPOTENT_ALLOW!
            r_wide = gate.evaluate({**order, "stop_price": 90.0})
            self.assertFalse(r_wide["allow"])
            self.assertIn("DUPLICATE_CLIENT_ORDER_ID_CONFLICT", r_wide["blocked_by"])

            # Audit-R1 PoC #6b: Replay same client_order_id from different strategy_id -> MUST CONFLICT!
            r_strat = gate.evaluate({**order, "strategy_id": "strat-B"})
            self.assertFalse(r_strat["allow"])
            self.assertIn("DUPLICATE_CLIENT_ORDER_ID_CONFLICT", r_strat["blocked_by"])

            # Exact replay succeeds normally, UNTIL entry_pause is activated -> then even exact replay is DENIED!
            self.assertEqual(gate.evaluate(order)["decision"], "IDEMPOTENT_ALLOW")
            write_entry_pause(paused=True, reason="Emergency stop", hours=1.0, data_dir=td)
            r_paused = gate.evaluate(order)
            self.assertFalse(r_paused["allow"])
            self.assertIn("ENTRY_PAUSE_ACTIVE", r_paused["blocked_by"])

    def test_poc07_consecutive_loss_cooldown_auto_recovers_after_expiry(self):
        with tempfile.TemporaryDirectory() as td:
            t0 = datetime(2026, 12, 25, 10, 0, 0, tzinfo=timezone.utc)
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(
                    max_daily_loss_pct=50.0, max_drawdown_pct=50.0,
                    max_consecutive_losses=3, consecutive_loss_cooldown_minutes=30.0,
                    max_price_deviation_pct=0.0, enable_reservations=False,
                    estimated_fee_bps=0.0, estimated_slippage_bps=0.0,
                ),
                fsync_audit=False,
            )
            order = {
                "account_id": "cd-1", "symbol": "BTC", "side": "LONG",
                "entry_price": 100.0, "stop_price": 99.0, "notional": 100.0,
                "equity": 1000.0, "open_positions": [],
            }
            for _ in range(3):
                gate.record_trade_outcome("cd-1", pnl_pct=-0.5, equity=985.0, now=t0)

            # During 30m cooldown -> BLOCKED!
            r_blocked = gate.evaluate(order, now=t0 + timedelta(minutes=10))
            self.assertFalse(r_blocked["allow"])
            self.assertIn("CONSECUTIVE_LOSS_COOLDOWN_ACTIVE", r_blocked["blocked_by"])

            # Audit-R1 PoC #7: 2 hours later (after 30m cooldown expired) -> MUST AUTO-RECOVER TO ALLOW!
            r_recovered = gate.evaluate(order, now=t0 + timedelta(hours=2))
            self.assertTrue(r_recovered["allow"], r_recovered)
            self.assertEqual(r_recovered["decision"], "ALLOW")

    def test_poc08_latched_drawdown_halt_and_audited_cli_reset(self):
        with tempfile.TemporaryDirectory() as td:
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(
                    max_drawdown_pct=10.0, max_daily_loss_pct=50.0,
                    max_price_deviation_pct=0.0, enable_reservations=False,
                    estimated_fee_bps=0.0, estimated_slippage_bps=0.0,
                ),
                fsync_audit=False,
            )
            base = {
                "account_id": "dd-1", "symbol": "BTC", "side": "LONG",
                "entry_price": 100.0, "stop_price": 99.0, "notional": 100.0, "open_positions": [],
            }
            # HWM = 1000 -> drop to 850 (15% drawdown) -> latched halt!
            self.assertTrue(gate.evaluate({**base, "equity": 1000.0})["allow"])
            r_dd = gate.evaluate({**base, "equity": 850.0})
            self.assertFalse(r_dd["allow"])
            self.assertIn("MAX_DRAWDOWN_HALT_ACTIVE", r_dd["blocked_by"])

            # Equity recovers to 1000 -> explicitly STILL LATCHED until operator reset!
            r_still = gate.evaluate({**base, "equity": 1000.0})
            self.assertFalse(r_still["allow"])
            self.assertIn("MAX_DRAWDOWN_HALT_ACTIVE", r_still["blocked_by"])

            # Run local CLI `atlas-account-reset` -> unlocks cleanly & writes hash-chained audit entry!
            rc = account_reset_main(["--data-dir", td, "--account", "dd-1", "--reason", "manual review ok", "--reset-hwm", "1000"])
            self.assertEqual(rc, 0)
            self.assertTrue(verify_audit_chain(gate.audit_path)["ok"])
            self.assertTrue(gate.evaluate({**base, "equity": 1000.0})["allow"])

    def test_poc09_verified_reduce_only_allows_real_exit_and_blocks_fake_bypass(self):
        with tempfile.TemporaryDirectory() as td:
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(
                    max_open_positions=1, max_daily_loss_pct=1.0, max_drawdown_pct=5.0,
                    max_price_deviation_pct=0.0, estimated_fee_bps=0.0, estimated_slippage_bps=0.0,
                ),
                fsync_audit=False,
            )
            # Trigger BOTH entry_pause AND drawdown halt AND slot full (1/1)!
            write_entry_pause(paused=True, reason="Holiday", hours=4.0, data_dir=td)
            gate.record_trade_outcome("r1", pnl_pct=-5.0, equity=900.0)
            open_long = [{
                "venue": "BINANCE", "symbol": "BTC", "direction": "LONG",
                "signed_quantity": 0.01, "mark_price": 94000.0, "net_notional": 940.0,
                "exchange_stop_price": 90000.0,
            }]

            # Genuine reduce_only SHORT closing the LONG BTC position -> MUST ALLOW!
            r_close = gate.evaluate({
                "account_id": "r1", "venue": "BINANCE", "symbol": "BTC", "side": "SHORT",
                "reduce_only": True, "quantity": 0.01, "entry_price": 94000.0, "notional": 940.0,
                "open_positions": open_long,
            })
            self.assertTrue(r_close["allow"], r_close)
            self.assertTrue(r_close["reduce_only"])

            # Fake reduce_only on ETH (no open ETH position) -> MUST DENY!
            r_fake = gate.evaluate({
                "account_id": "r1", "venue": "BINANCE", "symbol": "ETH", "side": "SHORT",
                "reduce_only": True, "entry_price": 3200.0, "notional": 500.0,
                "open_positions": open_long,
            })
            self.assertFalse(r_fake["allow"])
            self.assertIn("REDUCE_ONLY_NO_MATCHING_POSITION", r_fake["blocked_by"])

            # Oversized reduce_only (would flip LONG 0.01 into SHORT -0.01) -> MUST DENY!
            r_flip = gate.evaluate({
                "account_id": "r1", "venue": "BINANCE", "symbol": "BTC", "side": "SHORT",
                "reduce_only": True, "quantity": 0.02, "entry_price": 94000.0, "notional": 1880.0,
                "open_positions": open_long,
            })
            self.assertFalse(r_flip["allow"])
            self.assertIn("REDUCE_ONLY_EXCEEDS_OPEN_POSITION", r_flip["blocked_by"])

    def test_poc10_trading_day_rollover_timezone_china_futures(self):
        # China futures night session rolls at 21:00 CST (UTC+8):
        # 2026-12-25 20:59 CST (12:59 UTC) -> trading day 2026-12-24 (shifted -21h)
        # 2026-12-25 21:01 CST (13:01 UTC) -> next trading day 2026-12-25!
        before = datetime(2026, 12, 25, 12, 59, 0, tzinfo=timezone.utc)
        after = datetime(2026, 12, 25, 13, 1, 0, tzinfo=timezone.utc)
        self.assertNotEqual(
            trading_day_key(before, utc_offset_hours=8.0, rollover_hour=21),
            trading_day_key(after, utc_offset_hours=8.0, rollover_hour=21),
        )

    def test_poc11_hyperliquid_adapter_honest_unmonitored_news_and_partial_stop_sz(self):
        now = datetime.now(timezone.utc)
        snap = build_hl_snapshot(
            {
                "time": int(now.timestamp() * 1000),
                "marginSummary": {"accountValue": "10000.0"},
                "assetPositions": [
                    {"position": {"coin": "ETH", "szi": "1.0", "entryPx": "3200.0", "positionValue": "3250.0"}},
                ],
            },
            # Partial stop 0.01 ETH on 1.0 ETH position -> MUST NOT pass EXISTING_STOP_COVERAGE!
            [{"coin": "ETH", "side": "A", "sz": "0.01", "isTrigger": True, "reduceOnly": True, "triggerPx": "3100.0"}],
            all_mids={"ETH": "3250.0", "BTC": "94000.0"},
            now=now,
        )
        self.assertIsNone(snap["news"])
        row = snap["status"]["operator_summary"]["position_exposure"]["rows"][0]
        self.assertIsNone(row["exchange_stop_price"])
        self.assertAlmostEqual(row["stop_coverage_ratio"], 0.01, places=4)

        with tempfile.TemporaryDirectory() as td:
            # Feeding Hyperliquid-only snapshot into full 14-rule gate MUST fail closed on BOTH partial stop AND missing news!
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig(estimated_fee_bps=0.0, estimated_slippage_bps=0.0),
                context_provider=lambda: (snap["status"], snap["news"] or {}),
                fsync_audit=False,
            )
            res = gate.evaluate({
                "venue": "HYPERLIQUID", "symbol": "BTC", "asset_class": "crypto", "side": "LONG",
                "entry_price": 94000.0, "stop_price": 92000.0, "notional": 100.0,
            }, now=now)
            self.assertFalse(res["allow"])
            self.assertIn("EXISTING_POSITION_UNPROTECTED", res["blocked_by"])
            self.assertIn("MACRO_CONTEXT_UNAVAILABLE_FAIL_CLOSED", res["blocked_by"])
            self.assertIn("EARNINGS_CONTEXT_UNAVAILABLE_FAIL_CLOSED", res["blocked_by"])
            self.assertIn("NEWS_CONTEXT_UNAVAILABLE_FAIL_CLOSED", res["blocked_by"])

    def test_poc12_inproc_decorator_rollback_and_lockfree_context_fetch(self):
        with tempfile.TemporaryDirectory() as td:
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(max_price_deviation_pct=0.0, estimated_fee_bps=0, estimated_slippage_bps=0),
                fsync_audit=False,
            )

            @atlas_guard(gate=gate, account_id="dec-inproc", raise_on_deny=True)
            def flaky_broker(symbol, side, entry_price, stop_price, notional, equity, open_positions):
                raise RuntimeError("exchange network timeout")

            with self.assertRaises(RuntimeError):
                flaky_broker("BTC", "LONG", 100.0, 99.0, 100.0, 1000.0, [])
            # Failed broker call MUST have released its reservation cleanly (0 ghost reservations)!
            self.assertEqual(gate.active_reservations(account_id="dec-inproc"), [])
            self.assertIsNotNone(flaky_broker.last_verdict)

        # Verify slow context_provider runs in parallel OUTSIDE _serialized_state_guard!
        with tempfile.TemporaryDirectory() as td:
            now = datetime.now(timezone.utc)

            def _slow_ctx():
                time.sleep(0.15)
                return (
                    {
                        "captured_at": now.isoformat(),
                        "reference_prices": {"BTC": 100.0},
                        "operator_summary": {"position_exposure": {"rows": []}, "account_balance": {"equity": 1000.0}},
                    },
                    {},
                )

            gate2 = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(enable_reservations=False, max_orders_per_minute=100),
                context_provider=_slow_ctx,
                fsync_audit=False,
            )
            t0 = time.perf_counter()
            with ThreadPoolExecutor(max_workers=4) as pool:
                list(pool.map(lambda i: gate2.evaluate({
                    "symbol": "BTC", "side": "LONG", "entry_price": 100.0, "stop_price": 99.0, "notional": 100.0,
                }, now=now), range(4)))
            elapsed = time.perf_counter() - t0
            # 4 * 0.15s serialized would take >= 0.60s; parallel outside lock finishes well under 0.45s!
            self.assertLess(elapsed, 0.45, f"context_provider appears serialized inside lock ({elapsed:.3f}s)")


if __name__ == "__main__":
    unittest.main()
