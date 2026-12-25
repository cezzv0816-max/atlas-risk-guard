"""Adversarial concurrency & TOCTOU tests for the In-Flight Reservation Ledger."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from atlas_risk_guard import GateConfig, PreTradeRiskGate


class TestReservationAndToctou(unittest.TestCase):
    def test_idempotency_conflict_release_and_ttl_expiry(self):
        with tempfile.TemporaryDirectory() as td:
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(
                    max_open_positions=1,
                    max_other_sector_positions=1,
                    reservation_ttl_seconds=0.3,
                    estimated_fee_bps=0.0,
                    estimated_slippage_bps=0.0,
                    max_price_deviation_pct=0.0,
                ),
            )
            order = {
                "account_id": "a1", "client_order_id": "ord-001",
                "symbol": "BTC", "asset_class": "crypto", "side": "LONG",
                "entry_price": 100.0, "stop_price": 98.0,
                "notional": 200.0, "equity": 1000.0, "open_positions": [],
            }
            r1 = gate.evaluate(order)
            self.assertTrue(r1["allow"])
            self.assertEqual(r1["decision"], "ALLOW")
            resv_id = r1["reservation"]["reservation_id"]

            # Exact retry with same client_order_id -> IDEMPOTENT_ALLOW without consuming 2nd slot!
            r_retry = gate.evaluate(order)
            self.assertTrue(r_retry["allow"])
            self.assertEqual(r_retry["decision"], "IDEMPOTENT_ALLOW")
            self.assertEqual(r_retry["reservation"]["reservation_id"], resv_id)
            self.assertEqual(len(gate.active_reservations(account_id="a1")), 1)

            # Reusing same client_order_id with different notional -> DENY conflict!
            r_conflict = gate.evaluate({**order, "notional": 300.0})
            self.assertFalse(r_conflict["allow"])
            self.assertIn("DUPLICATE_CLIENT_ORDER_ID_CONFLICT", r_conflict["blocked_by"])

            # Different order while slot 1/1 is reserved -> BLOCKED by POSITION_SLOT_FULL!
            r2 = gate.evaluate({**order, "client_order_id": "ord-002", "symbol": "ETH"})
            self.assertFalse(r2["allow"])
            self.assertIn("POSITION_SLOT_FULL", r2["blocked_by"])

            # Release reservation -> slot immediately freed!
            released = gate.release_reservation(resv_id, account_id="a1")
            self.assertIsNotNone(released)
            r3 = gate.evaluate({**order, "client_order_id": "ord-003", "symbol": "ETH"})
            self.assertTrue(r3["allow"])

            # Wait for 0.3s TTL expiry -> next order automatically allowed!
            time.sleep(0.4)
            r4 = gate.evaluate({**order, "client_order_id": "ord-004", "symbol": "SOL"})
            self.assertTrue(r4["allow"])

    def test_16_thread_concurrent_toctou_never_exceeds_slots_or_leverage(self):
        with tempfile.TemporaryDirectory() as td:
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(
                    max_open_positions=5,
                    max_other_sector_positions=5,
                    max_total_leverage=2.5,  # Each order = 0.8x equity -> AT MOST 3 orders (2.4x <= 2.5x)!
                    max_single_order_equity_ratio=1.0,
                    max_orders_per_minute=100,
                    estimated_fee_bps=0.0,
                    estimated_slippage_bps=0.0,
                    max_price_deviation_pct=0.0,
                ),
                fsync_audit=False,
            )

            def _submit(i: int) -> dict:
                return gate.evaluate({
                    "account_id": "race-acct",
                    "client_order_id": f"race-{i}",
                    "symbol": f"SYM{i}",
                    "side": "LONG",
                    "entry_price": 100.0,
                    "stop_price": 99.0,  # 1% stop * 800 / 1000 = 0.8% risk <= 1.0%
                    "notional": 800.0,
                    "equity": 1000.0,
                    "open_positions": [],
                })

            with ThreadPoolExecutor(max_workers=16) as pool:
                results = list(pool.map(_submit, range(16)))

            allowed = [r for r in results if r["allow"]]
            denied = [r for r in results if not r["allow"]]
            self.assertEqual(len(allowed), 3, f"TOCTOU leak! Expected exactly 3 allowed (2.4x<=2.5x), got {len(allowed)}")
            self.assertEqual(len(denied), 13)
            self.assertTrue(all("LEVERAGE_EXCEEDS_LIMIT" in r["blocked_by"] for r in denied))

    def test_4_process_concurrent_toctou_never_exceeds_slot_cap(self):
        worker_code = (
            "import json, sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "from atlas_risk_guard import GateConfig, PreTradeRiskGate\n"
            "g = PreTradeRiskGate(data_dir=sys.argv[2], config=GateConfig.standalone_rules_only("
            "max_open_positions=3, max_other_sector_positions=3, max_orders_per_minute=100, "
            "estimated_fee_bps=0.0, estimated_slippage_bps=0.0, max_price_deviation_pct=0.0), fsync_audit=False)\n"
            "wid = sys.argv[3]\n"
            "allows = 0\n"
            "for i in range(4):\n"
            "    r = g.evaluate({'account_id': 'mp-race', 'client_order_id': f'p{wid}-{i}', "
            "'symbol': f'S{wid}_{i}', 'side': 'LONG', 'entry_price': 100.0, 'stop_price': 99.0, "
            "'notional': 200.0, 'equity': 1000.0, 'open_positions': []})\n"
            "    if r['allow']: allows += 1\n"
            "print(json.dumps({'allows': allows}))\n"
        )
        with tempfile.TemporaryDirectory() as td:
            procs = [
                subprocess.Popen(
                    [sys.executable, "-c", worker_code, str(ROOT), td, str(w)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                for w in range(4)
            ]
            total_allows = 0
            for p in procs:
                out, err = p.communicate(timeout=30)
                self.assertEqual(p.returncode, 0, err)
                total_allows += json.loads(out.strip())["allows"]
            # 16 total orders across 4 OS processes against max_open_positions=3 -> EXACTLY 3 allowed!
            self.assertEqual(total_allows, 3, f"Cross-process TOCTOU leak: {total_allows} != 3")


if __name__ == "__main__":
    unittest.main()
