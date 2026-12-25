"""Tests for cross-platform timed file locks, append-only audit chain, HMAC, head/tail checks & XSS escaping."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from atlas_risk_guard import (
    GateConfig,
    PreTradeRiskGate,
    build_audit_report,
    render_html_report,
    timed_file_lock,
    verify_audit_chain,
)


class TestAuditAndLocks(unittest.TestCase):
    def test_timed_file_lock_raises_timeout_when_held_by_another_process(self):
        holder_code = (
            "import sys, time\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "from atlas_risk_guard import timed_file_lock\n"
            "with timed_file_lock(sys.argv[2], timeout_s=5.0):\n"
            "    print('LOCKED', flush=True)\n"
            "    time.sleep(1.0)\n"
        )
        with tempfile.TemporaryDirectory() as td:
            lock_p = pathlib.Path(td) / "test.lock"
            with subprocess.Popen(
                [sys.executable, "-c", holder_code, str(ROOT), str(lock_p)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            ) as proc:
                assert proc.stdout is not None
                ready = proc.stdout.readline().strip()
                self.assertEqual(ready, "LOCKED")
                with self.assertRaises(TimeoutError):
                    with timed_file_lock(lock_p, timeout_s=0.15):
                        pass
                proc.communicate(timeout=10)

    def test_hmac_genesis_head_truncation_and_tail_anchor(self):
        with tempfile.TemporaryDirectory() as td:
            key = "v2-hmac-secret"
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(enable_reservations=False, estimated_fee_bps=0, estimated_slippage_bps=0, max_price_deviation_pct=0),
                hmac_key=key,
                fsync_audit=True,
            )
            for i in range(3):
                r = gate.evaluate({
                    "symbol": f"SYM{i}", "side": "LONG", "entry_price": 100.0, "stop_price": 98.0,
                    "notional": 100.0, "equity": 1000.0, "open_positions": [],
                })
                self.assertIn("hmac_sha256", r["audit"])
                self.assertEqual(len(r["config_sha256"]), 64)

            ok = verify_audit_chain(gate.audit_path, hmac_key=key)
            self.assertTrue(ok["ok"])
            self.assertTrue(ok["hmac_verified"])
            self.assertEqual(ok["checked"], 3)

            bad_key = verify_audit_chain(gate.audit_path, hmac_key="wrong-key")
            self.assertFalse(bad_key["ok"])
            self.assertIn("HMAC_INVALID", bad_key["error"])

            # Delete record #1 (head truncation) -> rejected by default
            lines = [ln for ln in gate.audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            gate.audit_path.write_text("\n".join(lines[1:]) + "\n", encoding="utf-8")
            head_bad = verify_audit_chain(gate.audit_path, hmac_key=key)
            self.assertFalse(head_bad["ok"])
            self.assertIn("HEAD_TRUNCATED_NOT_GENESIS", head_bad["error"])

            # Explicit rotated segment check succeeds
            rot_ok = verify_audit_chain(gate.audit_path, allow_truncated_head=True, hmac_key=key)
            self.assertTrue(rot_ok["ok"])

    def test_corrupted_audit_tail_fails_closed_and_rolls_back_reservation(self):
        with tempfile.TemporaryDirectory() as td:
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(estimated_fee_bps=0, estimated_slippage_bps=0, max_price_deviation_pct=0),
            )
            gate.audit_path.write_text("{corrupt-tail\n", encoding="utf-8")
            res = gate.evaluate({
                "symbol": "BTC", "side": "LONG", "entry_price": 100.0, "stop_price": 98.0,
                "notional": 100.0, "equity": 1000.0, "open_positions": [],
            })
            self.assertFalse(res["allow"])
            self.assertEqual(res["outcome_type"], "SYSTEM_ERROR")
            self.assertIn("AUDIT_WRITE_FAILED_FAIL_CLOSED", res["blocked_by"])
            # Reservation must NOT remain leaked after failed audit persistence!
            self.assertEqual(gate.active_reservations(), [])

    def test_html_report_escapes_untrusted_fields(self):
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "pre_trade_audit.jsonl"
            rec = {
                "checked_at": datetime.now(timezone.utc).isoformat(),
                "decision": "DENY", "outcome_type": "BUSINESS_REJECT", "would_block": True,
                "instrument": "<script>alert(1)</script>", "side": "LONG",
                "violations": [{"policy": "MAX_STOP_DISTANCE", "code": "FINAL_STOP_DISTANCE_INVALID", "details": {"stop_pct": 9.9, "max_stop_pct": 6.0}}],
                "audit": {"seq": "<img src=x onerror=alert(2)>", "prev_sha256": "0" * 64, "entry_sha256": "a" * 64},
            }
            p.write_text(json.dumps(rec) + "\n", encoding="utf-8")
            html_doc = render_html_report(build_audit_report(p))
            self.assertNotIn("<script>alert(1)</script>", html_doc)
            self.assertNotIn("<img src=x onerror=alert(2)>", html_doc)


if __name__ == "__main__":
    unittest.main()
