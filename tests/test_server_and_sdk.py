"""HTTP production server security, reservation endpoints, input fuzzing, Mixin & Decorator tests."""
from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from atlas_risk_guard import (
    AtlasGuardClient,
    AtlasGuardMixin,
    GateConfig,
    RiskGateDenied,
    __version__,
    atlas_guard,
    create_production_server,
)


def _http_call(url: str, *, method: str = "GET", body: bytes | None = None, headers: dict[str, str] | None = None) -> tuple[int, dict]:
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            raw = resp.read().decode("utf-8")
            try:
                return resp.status, json.loads(raw)
            except ValueError:
                return resp.status, {"raw": raw}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        try:
            return exc.code, json.loads(raw)
        except ValueError:
            return exc.code, {"raw": raw}


class TestServerAndSdk(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.token = "v2-prod-trader-secret"
        self.op_token = "v2-prod-operator-secret"
        self.srv = create_production_server(
            host="127.0.0.1",
            port=0,
            data_dir=self._td.name,
            config=GateConfig.standalone_rules_only(
                max_open_positions=2,
                max_other_sector_positions=2,
                max_daily_loss_pct=2.0,
                estimated_fee_bps=0.0,
                estimated_slippage_bps=0.0,
                max_price_deviation_pct=0.0,
            ),
            api_token=self.token,
            operator_token=self.op_token,
        )
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        self._thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self._thread.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self._td.cleanup()

    def test_security_boundary_reservations_and_outcome_endpoints(self):
        # Non-loopback without token must refuse startup
        with self.assertRaises(RuntimeError):
            create_production_server(host="0.0.0.0", port=0, data_dir=self._td.name)

        # Auth, CSRF 415, Cross-Origin 403, Host 403, Read-Only entry-pause 403
        st_unauth, _ = _http_call(f"{self.base}/metrics")
        self.assertEqual(st_unauth, 401)
        st_csrf, _ = _http_call(
            f"{self.base}/api/v1/pre-trade-check", method="POST", body=b"{}",
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": "text/plain"},
        )
        self.assertEqual(st_csrf, 415)
        st_orig, _ = _http_call(
            f"{self.base}/api/v1/pre-trade-check", method="POST", body=b"{}",
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json", "Origin": "https://evil.example"},
        )
        self.assertEqual(st_orig, 403)
        st_ep, _ = _http_call(
            f"{self.base}/api/v1/entry-pause", method="POST", body=b'{"paused":true}',
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"},
        )
        self.assertEqual(st_ep, 403)

        # Identical trader and operator tokens must refuse startup!
        with self.assertRaises(RuntimeError):
            create_production_server(
                host="127.0.0.1", port=0, data_dir=self._td.name,
                api_token="same-secret", operator_token="same-secret",
            )

        client = AtlasGuardClient(
            base_url=self.base, api_token=self.token, operator_token=self.op_token, account_id="live-1"
        )
        h = client.health()
        self.assertTrue(h["ok"])
        self.assertEqual(h["version"], __version__)

        # Check creates reservation; trader token CANNOT release it (403!), operator token CAN!
        v1 = client.check(
            symbol="BTC", asset_class="crypto", side="LONG",
            entry_price=100.0, stop_price=98.0, notional=100.0, equity=1000.0,
            client_order_id="coid-http-1", open_positions=[],
        )
        self.assertTrue(v1["allow"])
        rid = v1["reservation"]["reservation_id"]
        st_trader_rel, _ = _http_call(
            f"{self.base}/api/v1/reservations/{rid}/release", method="POST", body=b"{}",
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"},
        )
        self.assertEqual(st_trader_rel, 403)
        rel = client.release_reservation(rid)
        self.assertTrue(rel["ok"])

        # Trader token CANNOT post /account-state/outcome (403!)
        st_trader_out, _ = _http_call(
            f"{self.base}/api/v1/account-state/outcome", method="POST", body=b'{"pnl_pct": 50.0}',
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"},
        )
        self.assertEqual(st_trader_out, 403)

        # Operator recording -2.5% daily loss via HTTP triggers DAILY_LOSS_LIMIT_EXCEEDED on next order
        client.record_trade_outcome(pnl_pct=-2.5, equity=975.0)
        v_halt = client.check(
            symbol="ETH", asset_class="crypto", side="LONG",
            entry_price=100.0, stop_price=98.0, notional=100.0, equity=975.0, open_positions=[],
        )
        self.assertFalse(v_halt["allow"])
        self.assertIn("DAILY_LOSS_LIMIT_EXCEEDED", v_halt["blocked_by"])

        # Operator audited reset unlocks cleanly
        rst = client.reset_account_circuit_breakers(reason="desk review ok", reset_hwm_to_equity=975.0)
        self.assertTrue(rst["ok"])
        v_ok = client.check(
            symbol="ETH", asset_class="crypto", side="LONG",
            entry_price=100.0, stop_price=98.0, notional=100.0, equity=975.0, open_positions=[],
        )
        self.assertTrue(v_ok["allow"])

    def test_http_input_fuzzing_never_500s_and_always_fails_closed(self):
        auth = {"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"}
        fuzz_bodies = [
            b"",
            b"null",
            b"[]",
            b'"just a string"',
            b"{invalid json",
            b'{"symbol": null, "side": 123, "entry_price": "NaN", "stop_price": "Infinity"}',
            b'{"symbol": "\x00\xff", "side": "LONG", "entry_price": true, "stop_price": false}',
            b'{"symbol": "BTC", "side": "LONG", "entry_price": 100, "stop_price": 98, "open_positions": "not-a-list"}',
            b'{"symbol": "BTC", "side": "LONG", "entry_price": 100, "stop_price": 98, "contract_multiplier": -5}',
            b'{"symbol": "BTC", "side": "LONG", "entry_price": 100, "stop_price": 98, "fx_rate": 0}',
            b"x" * 70000,  # Oversized > 64KB
        ]
        for raw in fuzz_bodies:
            code, body = _http_call(f"{self.base}/api/v1/pre-trade-check", method="POST", body=raw, headers=auth)
            self.assertIn(code, (200, 400), f"Unexpected HTTP {code} for fuzz payload {raw[:40]!r}: {body}")
            if code == 200:
                self.assertFalse(body.get("allow"), f"Fuzz payload unexpectedly allowed: {raw[:40]!r}")

    def test_mixin_and_decorator_with_bearer_auth(self):
        url, tok = self.base, self.token
        called = []

        class _NoSuperStrat(AtlasGuardMixin):
            atlas_guard_url = url
            atlas_guard_api_token = tok
            atlas_guard_account_id = "ft-1"
            stoploss = -0.10  # 10% > 8% crypto cap -> DENY!

            def atlas_resolve_open_positions(self):
                return []

            def confirm_trade_entry(self, pair, order_type, amount, rate, tif, now, tag, side, **kw):
                called.append(pair)
                return True

        st = _NoSuperStrat()
        self.assertFalse(st.confirm_trade_entry("BTC/USDT", "limit", 0.002, 94000.0, "GTC", None, "t", "long"))
        self.assertEqual(called, [])

        @atlas_guard(url=url, api_token=tok, account_id="dec-1", raise_on_deny=True)
        def submit(symbol, side, entry_price, stop_price, notional, equity, open_positions, asset_class="crypto"):
            return {"sent": True}

        with self.assertRaises(RiskGateDenied):
            submit("BTC", "LONG", 100.0, 90.0, 100.0, 1000.0, [])
        self.assertEqual(submit("BTC", "LONG", 100.0, 98.0, 100.0, 1000.0, []), {"sent": True})


if __name__ == "__main__":
    unittest.main()
