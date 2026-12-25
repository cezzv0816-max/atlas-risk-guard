"""Comprehensive tests for CLI entrypoints, HTTP server GET/POST endpoints, config validation & news/earnings rules."""
from __future__ import annotations

import contextlib
from datetime import datetime, timedelta, timezone
import io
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
    GateConfig,
    PreTradeRiskGate,
    RiskCheck,
    build_audit_report,
    create_production_server,
    make_json_file_context_provider,
    read_entry_pause,
    render_html_report,
    render_markdown_report,
    run_preflight_canary,
    write_entry_pause,
)
from atlas_risk_guard.audit_report import main as audit_report_main
from atlas_risk_guard.entry_pause import main as entry_pause_main
from atlas_risk_guard.preflight_canary import main as preflight_canary_main
from atlas_risk_guard.verify_audit import main as verify_audit_main


def _http(url: str, *, method: str = "GET", body: bytes | None = None, headers: dict[str, str] | None = None) -> tuple[int, str]:
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8")


class TestCliEndpointsAndCoverage(unittest.TestCase):
    def test_verify_audit_and_audit_report_clis(self):
        with tempfile.TemporaryDirectory() as td:
            key = "cli-hmac-key"
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(
                    mode="shadow", max_price_deviation_pct=0.0, estimated_fee_bps=0.0, estimated_slippage_bps=0.0
                ),
                hmac_key=key,
                fsync_audit=False,
            )
            # Generate PASS + SHADOW_ALLOW (wide stop) records across 2 strategies
            gate.evaluate({
                "account_id": "a1", "strategy_id": "s1", "symbol": "BTC", "side": "LONG",
                "entry_price": 100.0, "stop_price": 99.0, "notional": 100.0, "equity": 1000.0, "open_positions": [],
            })
            gate.evaluate({
                "account_id": "a1", "strategy_id": "s2", "symbol": "ETH", "side": "SHORT",
                "entry_price": 100.0, "stop_price": 115.0, "notional": 100.0, "equity": 1000.0, "open_positions": [],
            })

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(verify_audit_main([str(gate.audit_path), "--hmac-key", key]), 0)
                self.assertEqual(verify_audit_main([str(gate.audit_path), "--hmac-key", "wrong-key"]), 1)

                out_md = pathlib.Path(td) / "rep.md"
                out_html = pathlib.Path(td) / "rep.html"
                self.assertEqual(audit_report_main([str(gate.audit_path), "--format", "md", "--out", str(out_md), "--hmac-key", key]), 0)
                self.assertEqual(audit_report_main([str(gate.audit_path), "--format", "html", "--out", str(out_html), "--hmac-key", key]), 0)
                self.assertEqual(audit_report_main([str(gate.audit_path), "--format", "json", "--account-id", "a1", "--strategy-id", "s2", "--hmac-key", key]), 0)

            self.assertIn("Atlas Risk Guard", out_md.read_text(encoding="utf-8"))
            self.assertIn("FINAL_STOP_DISTANCE_INVALID", out_html.read_text(encoding="utf-8"))

            # Verify gate.history filtering
            hist_s2 = gate.history(10, account_id="a1", strategy_id="s2")
            self.assertEqual(len(hist_s2), 1)
            self.assertEqual(hist_s2[0]["decision"], "SHADOW_ALLOW")

            rep = build_audit_report(gate.audit_path, hmac_key=key)
            self.assertIn("## Rule Breakdown", render_markdown_report(rep))
            self.assertIn("</html>", render_html_report(rep))

    def test_entry_pause_and_preflight_canary_clis_and_edge_cases(self):
        with tempfile.TemporaryDirectory() as td:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(entry_pause_main(["--data-dir", td, "status"]), 0)
                self.assertEqual(entry_pause_main(["--data-dir", td, "on", "--hours", "1", "--reason", "CNY Holiday"]), 0)
                self.assertTrue(read_entry_pause(data_dir=td)["active"])
                self.assertEqual(entry_pause_main(["--data-dir", td, "off"]), 0)
                self.assertFalse(read_entry_pause(data_dir=td)["active"])

                # Canary CLI passes cleanly in standalone-rules-only mode
                self.assertEqual(preflight_canary_main(["--standalone-rules-only", "--data-dir", td]), 0)

            # Auto-expired entry_pause resolves inactive
            past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
            write_entry_pause(paused=True, reason="Old", until=past, data_dir=td)
            self.assertFalse(read_entry_pause(data_dir=td)["active"])

            # Invalid hours raises ValueError
            with self.assertRaises(ValueError):
                write_entry_pause(paused=True, hours=-5.0, data_dir=td)

            # Corrupted entry_pause file fails closed in BOTH read_entry_pause, canary & CLI
            ep_file = pathlib.Path(td) / "entry_pause.json"
            ep_file.write_text("{corrupt-json", encoding="utf-8")
            self.assertEqual(read_entry_pause(data_dir=td)["status"], "INVALID_FAIL_CLOSED")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(entry_pause_main(["--data-dir", td, "status"]), 2)
                self.assertEqual(preflight_canary_main(["--standalone-rules-only", "--data-dir", td]), 2)

            # Live canary failure paths: broken config, broken context provider, stale context
            bad_cfg_gate = PreTradeRiskGate(data_dir=td, config=GateConfig(config_error="broken"), fsync_audit=False)
            self.assertEqual(run_preflight_canary(bad_cfg_gate)["status"], "FAIL")

            ep_file.unlink()
            def _boom():
                raise RuntimeError("broker down")

            err_gate = PreTradeRiskGate(data_dir=td, context_provider=_boom, fsync_audit=False)
            self.assertEqual(run_preflight_canary(err_gate)["status"], "FAIL")

            old_ts = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
            stale_gate = PreTradeRiskGate(
                data_dir=td,
                context_provider=lambda: ({"captured_at": old_ts}, {"checked_at": old_ts}),
                fsync_audit=False,
            )
            rep_stale = run_preflight_canary(stale_gate)
            self.assertEqual(rep_stale["status"], "FAIL")
            self.assertIn("ACCOUNT_CONTEXT_STALE", str(rep_stale["failures"]))

    def test_server_all_endpoints_context_file_and_client_fail_open_vs_closed(self):
        with tempfile.TemporaryDirectory() as td:
            ctx_path = pathlib.Path(td) / "ctx.json"
            now = datetime.now(timezone.utc).isoformat()
            ctx_path.write_text(json.dumps({
                "status": {
                    "captured_at": now,
                    "reference_prices": {"BTC": 100.0},
                    "operator_summary": {"account_balance": {"equity": 1000.0, "currency": "USD"}, "position_exposure": {"rows": []}},
                    "catalyst_veto": {"active": {}},
                },
                "news": {"checked_at": now, "calendar": [], "events": []},
            }), encoding="utf-8")

            # Test make_json_file_context_provider valid, flat-dict, missing, and corrupt JSON
            st, nw = make_json_file_context_provider(ctx_path)()
            self.assertIn("captured_at", st)
            self.assertIn("checked_at", nw)

            flat_path = pathlib.Path(td) / "flat.json"
            flat_path.write_text(json.dumps({"captured_at": now}), encoding="utf-8")
            st_f, nw_f = make_json_file_context_provider(flat_path)()
            self.assertEqual(st_f["captured_at"], nw_f["captured_at"])

            with self.assertRaises(FileNotFoundError):
                make_json_file_context_provider(pathlib.Path(td) / "missing.json")()
            bad_ctx = pathlib.Path(td) / "bad.json"
            bad_ctx.write_text("[]", encoding="utf-8")
            with self.assertRaises(ValueError):
                make_json_file_context_provider(bad_ctx)()

            srv = create_production_server(
                host="127.0.0.1", port=0, data_dir=td,
                context_file=ctx_path,
                api_token="trader-t", operator_token="op-t",
                allow_http_entry_pause=True,
            )
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            t_hdr = {"Authorization": "Bearer trader-t"}
            o_hdr = {"Authorization": "Bearer op-t", "Content-Type": "application/json"}
            try:
                # Unauthenticated /health returns redacted view; authenticated returns full snapshot
                c_unauth, b_unauth = _http(f"{base}/health")
                self.assertEqual(c_unauth, 200)
                self.assertNotIn("config_sha256", json.loads(b_unauth))
                c_auth, b_auth = _http(f"{base}/health", headers=t_hdr)
                self.assertEqual(c_auth, 200)
                self.assertIn("config_sha256", json.loads(b_auth))

                # Invalid Host & Cross-Origin GET blocked with 403
                self.assertEqual(_http(f"{base}/health", headers={"Host": "evil.example"})[0], 403)
                self.assertEqual(_http(f"{base}/health", headers={"Origin": "https://evil.example"})[0], 403)

                # Exercise client check + confirm_reservation + GET endpoints
                cli = AtlasGuardClient(base_url=base, api_token="trader-t", operator_token="op-t")
                v = cli.check(
                    symbol="BTC", side="LONG", entry_price=100.0, stop_price=99.0,
                    notional=100.0, client_order_id="srv-c1",
                )
                self.assertTrue(v["allow"], v)
                rid = v["reservation"]["reservation_id"]
                self.assertTrue(cli.confirm_reservation(rid)["ok"])

                self.assertEqual(_http(f"{base}/metrics", headers=t_hdr)[0], 200)
                self.assertEqual(_http(f"{base}/api/v1/reservations", headers=t_hdr)[0], 200)
                self.assertEqual(_http(f"{base}/api/v1/pre-trade-check/history?limit=5", headers=t_hdr)[0], 200)
                self.assertEqual(_http(f"{base}/api/v1/pre-trade-check/verify", headers=t_hdr)[0], 200)
                self.assertEqual(_http(f"{base}/api/v1/pre-trade-check/report?format=json", headers=t_hdr)[0], 200)
                self.assertEqual(_http(f"{base}/api/v1/pre-trade-check/report?format=md", headers=t_hdr)[0], 200)
                self.assertEqual(_http(f"{base}/api/v1/pre-trade-check/report?format=html", headers=t_hdr)[0], 200)
                self.assertEqual(_http(f"{base}/api/v1/entry-pause", headers=t_hdr)[0], 200)
                self.assertEqual(_http(f"{base}/api/v1/preflight-canary?refresh=1", headers=t_hdr)[0], 200)
                self.assertEqual(_http(f"{base}/api/v1/preflight-canary", method="POST", body=b"", headers=t_hdr)[0], 200)
                self.assertEqual(_http(f"{base}/does-not-exist", headers=t_hdr)[0], 404)
                self.assertEqual(_http(f"{base}/does-not-exist", method="POST", body=b"{}", headers=o_hdr)[0], 404)

                # Opt-in HTTP entry-pause mutation requires operator token (trader gets 403)
                self.assertEqual(
                    _http(f"{base}/api/v1/entry-pause", method="POST", body=b'{"paused":true}',
                          headers={"Authorization": "Bearer trader-t", "Content-Type": "application/json"})[0],
                    403,
                )
                self.assertEqual(
                    _http(f"{base}/api/v1/entry-pause", method="POST", body=b'{"paused":true,"hours":1,"reason":"maint"}',
                          headers=o_hdr)[0],
                    200,
                )
                self.assertEqual(
                    _http(f"{base}/api/v1/entry-pause", method="POST", body=b'{"paused":false}', headers=o_hdr)[0],
                    200,
                )
            finally:
                srv.shutdown()
                srv.server_close()

            # Client degraded verdicts when server is unreachable (fail_closed=True vs False)
            c_closed = AtlasGuardClient(base_url="http://127.0.0.1:1", timeout=0.1, fail_closed=True)
            self.assertFalse(c_closed.health()["ok"])
            v_dc = c_closed.check(symbol="BTC", side="LONG", entry_price=100.0, stop_price=99.0)
            self.assertFalse(v_dc["allow"])
            self.assertIn("GATE_UNREACHABLE_FAIL_CLOSED", v_dc["blocked_by"])

            c_open = AtlasGuardClient(base_url="http://127.0.0.1:1", timeout=0.1, fail_closed=False)
            v_do = c_open.check(symbol="BTC", side="LONG", entry_price=100.0, stop_price=99.0)
            self.assertTrue(v_do["allow"])
            self.assertEqual(v_do["decision"], "FAIL_OPEN_ALLOW")

    def test_config_validation_params_by_and_earnings_news_catalyst_rules(self):
        # params_by scoped precedence: base < account < strategy < symbol
        cfg = GateConfig.from_dict({
            "mode": "enforce",
            "max_loss_per_trade_pct": 1.0,
            "fomc_blackout_enabled": False,
            "earnings_guard_enabled": False,
            "news_veto_enabled": False,
            "require_live_context": False,
            "max_price_deviation_pct": 0.0,
            "params_by": {
                "accounts": {"a1": {"max_loss_per_trade_pct": 0.8, "fx_rates": {"EUR/USD": 1.1}}},
                "strategies": {"s1": {"max_loss_per_trade_pct": 0.6, "sector_map": {"BTC": "crypto"}}},
                "symbols": {"BTC": {"max_loss_per_trade_pct": 0.5, "symbol_exchange_filters": {"BTC": {"min_notional": 100.0}}}},
            },
        })
        eff, applied = cfg.resolve_for("a1", "s1", ("BINANCE:BTC", "BTC"))
        self.assertAlmostEqual(eff.max_loss_per_trade_pct, 0.5)
        self.assertEqual(applied, ["account:a1", "strategy:s1", "symbol:BTC"])

        # Invalid configs fail validation cleanly
        for bad in (
            {"mode": "invalid"},
            {"unknown_field": 123},
            {"max_stop_distance_pct": -1.0},
            {"gap_risk_multiplier": 0.5},
            {"trading_day_rollover_hour": 25},
            {"trading_day_utc_offset_hours": 20.0},
            {"max_open_positions": 0},
            {"max_orders_per_minute": -1},
            {"max_reduce_orders_per_minute": -1},
            {"symbol_exchange_filters": {"BTC": {"unknown": 1.0}}},
            {"instrument_specs": {"BTC": {"unknown": 1.0}}},
            {"sector_map": {"BTC": ""}},
            {"params_by": {"bad_scope": {}}},
        ):
            with self.assertRaises(ValueError, msg=f"Expected ValueError for {bad}"):
                GateConfig.from_dict(bad)

        with tempfile.TemporaryDirectory() as td:
            bad_file = pathlib.Path(td) / "bad_cfg.json"
            bad_file.write_text("{not-json", encoding="utf-8")
            self.assertIsNotNone(GateConfig.from_file_fail_closed(bad_file).config_error)

            # Earnings ±24h hit + status.catalyst_veto hit + news.events VETO hit + old >24h news ignored
            now = datetime.now(timezone.utc)
            provider = lambda: (
                {
                    "captured_at": now.isoformat(),
                    "reference_prices": {"AAPL": 230.0, "NVDA": 140.0, "MSFT": 420.0},
                    "operator_summary": {"account_balance": {"equity": 10000.0, "currency": "USD"}, "position_exposure": {"rows": []}},
                    "catalyst_veto": {
                        "active": {
                            "AAPL": {
                                "verdict": "MAJOR_BULLISH",
                                "until": (now + timedelta(hours=2)).isoformat(),
                                "headline": "Apple major supply agreement",
                            }
                        }
                    },
                },
                {
                    "checked_at": now.isoformat(),
                    "calendar": [{"symbol": "AAPL", "title": "AAPL Q4 Earnings", "scheduled_at": (now + timedelta(hours=4)).isoformat()}],
                    "events": [
                        {
                            "use_state": "VETO_ACTIVE",
                            "title": "NVDA export restriction flash",
                            "mappings": [{"symbol": "NVDA"}],
                            "records": [{"published_at": (now - timedelta(hours=1)).isoformat(), "title": "NVDA flash"}],
                        },
                        {
                            "use_state": "VETO_ACTIVE",
                            "title": "MSFT stale 48h old headline",
                            "mappings": [{"symbol": "MSFT"}],
                            "records": [{"published_at": (now - timedelta(hours=48)).isoformat(), "title": "Old MSFT"}],
                        },
                    ],
                },
            )
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig(estimated_fee_bps=0.0, estimated_slippage_bps=0.0, allow_request_mode_override=False),
                context_provider=provider,
                fsync_audit=False,
            )

            # Register a pass-through custom rule via register_rule()
            class _NoopRule:
                name = "NOOP"
                def evaluate(self, ctx):
                    return [RiskCheck(self.name, True, "OK", "noop")]
            gate.register_rule(_NoopRule(), index=0)

            # AAPL SHORT hits BOTH earnings ±24h AND bullish catalyst_veto; mode="shadow" attempt is ignored!
            r_aapl = gate.evaluate({
                "symbol": "AAPL", "asset_class": "equity", "side": "SHORT", "mode": "shadow",
                "entry_price": 230.0, "stop_price": 234.0, "notional": 100.0,
            }, now=now)
            self.assertFalse(r_aapl["allow"])
            self.assertTrue(r_aapl.get("mode_override_ignored"))
            self.assertIn("EARNINGS_WINDOW_24H_PROTECTION", r_aapl["blocked_by"])
            self.assertIn("CATALYST_VETO_ACTIVE", r_aapl["blocked_by"])

            # NVDA LONG hits fresh news.events VETO
            r_nvda = gate.evaluate({
                "symbol": "NVDA", "asset_class": "equity", "side": "LONG",
                "entry_price": 140.0, "stop_price": 137.0, "notional": 100.0,
            }, now=now)
            self.assertFalse(r_nvda["allow"])
            self.assertIn("CATALYST_VETO_ACTIVE", r_nvda["blocked_by"])

            # MSFT LONG ignores >24h old news VETO -> ALLOW!
            r_msft = gate.evaluate({
                "symbol": "MSFT", "asset_class": "equity", "side": "LONG",
                "entry_price": 420.0, "stop_price": 412.0, "notional": 100.0,
            }, now=now)
            self.assertTrue(r_msft["allow"], r_msft)


if __name__ == "__main__":
    unittest.main()
