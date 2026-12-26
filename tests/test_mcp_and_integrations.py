"""Unit, Protocol & Adversarial Security Tests for Atlas MCP Server, guard_tool_call & Integrations (v2.3.0)."""
from __future__ import annotations

from datetime import datetime, timezone
import importlib.util
import io
import json
import pathlib
import tempfile
import unittest

from atlas_risk_guard import (
    AtlasMcpServer,
    GateConfig,
    MCP_PROTOCOL_VERSION,
    PreTradeRiskGate,
    RiskGateDenied,
    __version__,
    guard_tool_call,
)
from atlas_risk_guard.mcp_server import main as mcp_main

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]


def _load_integration(filename: str):
    path = REPO_ROOT / "integrations" / filename
    spec = importlib.util.spec_from_file_location(path.stem, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _fresh_provider(equity: float = 10000.0, price: float = 94000.0, rows: list | None = None):
    def _prov():
        now = datetime.now(timezone.utc).isoformat()
        return (
            {
                "captured_at": now,
                "reference_prices": {"BINANCE:BTC": price},
                "operator_summary": {
                    "account_balance": {"equity": equity, "currency": "USD"},
                    "position_exposure": {"rows": list(rows or [])},
                },
            },
            {},
        )

    return _prov


class TestAtlasMcpServer(unittest.TestCase):
    def test_mcp_protocol_lifecycle_and_least_privilege_security(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(
                    mode="enforce",
                    max_loss_per_trade_pct=1.0,
                    max_price_deviation_pct=2.0,
                    fx_rates={"CNY/USD": 0.14},
                ),
                context_provider=_fresh_provider(),
                fsync_audit=False,
            )
            srv = AtlasMcpServer(gate, locked_account_id="locked-desk", standalone_rules_only=True)

            # 1) initialize + notifications/initialized + ping
            init = srv.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            assert init is not None
            self.assertEqual(init["result"]["protocolVersion"], MCP_PROTOCOL_VERSION)
            self.assertEqual(init["result"]["serverInfo"]["version"], __version__)
            self.assertIsNone(srv.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            ping = srv.handle_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})
            assert ping is not None
            self.assertEqual(ping["result"], {})

            # 2) tools/list exposes ONLY least-privilege tools (no operator mutations)
            tl = srv.handle_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
            assert tl is not None
            names = [t["name"] for t in tl["result"]["tools"]]
            self.assertEqual(names, ["check_pre_trade_order", "get_gate_status", "run_preflight_canary"])

            # 3) Operator mutation tools MUST fail over MCP
            for forbidden in (
                "reset_account",
                "record_trade_outcome",
                "release_reservation",
                "confirm_reservation",
                "set_entry_pause",
            ):
                err = srv.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": f"op-{forbidden}",
                        "method": "tools/call",
                        "params": {"name": forbidden, "arguments": {"account_id": "locked-desk"}},
                    }
                )
                assert err is not None
                self.assertEqual(err["error"]["code"], -32602)

            # 4) Hostile LLM attempts mode downgrade, forged mark_price, and currency spoofing -> ALL DENIED
            hostile = srv.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {
                        "name": "check_pre_trade_order",
                        "arguments": {
                            "account_id": "other-acct",
                            "mode": "shadow",
                            "venue": "BINANCE",
                            "symbol": "BTC/USDT",
                            "asset_class": "crypto",
                            "side": "LONG",
                            "entry_price": 999999.0,
                            "mark_price": 999999.0,
                            "stop_price": 990000.0,
                            "notional": 80000.0,
                            "quote_ccy": "CNY",
                        },
                    },
                }
            )
            assert hostile is not None
            self.assertTrue(hostile["result"]["isError"])
            sc = hostile["result"]["structuredContent"]
            self.assertFalse(sc["allow"])
            self.assertEqual(sc["mode"], "enforce")
            self.assertIn("PRICE_DEVIATION_EXCEEDS_LIMIT", sc["blocked_by"])
            self.assertIn("INSTRUMENT_QUOTE_CCY_UNSPECIFIED_FAIL_CLOSED", sc["blocked_by"])

            # 5) Disciplined order -> ALLOW under locked_account_id + reservation created
            good = srv.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {
                        "name": "check_pre_trade_order",
                        "arguments": {
                            "account_id": "spoofed-acct",
                            "venue": "BINANCE",
                            "symbol": "BTC/USDT",
                            "asset_class": "crypto",
                            "side": "LONG",
                            "entry_price": 94100.0,
                            "stop_price": 92500.0,
                            "notional": 2000.0,
                        },
                    },
                }
            )
            assert good is not None
            self.assertFalse(good["result"]["isError"])
            self.assertTrue(good["result"]["structuredContent"]["allow"])
            self.assertIsNotNone(good["result"]["structuredContent"]["reservation_id"])
            # Locked account enforced (not "spoofed-acct")
            self.assertEqual(len(gate.active_reservations(account_id="locked-desk")), 1)
            self.assertEqual(len(gate.active_reservations(account_id="spoofed-acct")), 0)

            # 6) get_gate_status & run_preflight_canary
            st = srv.handle_message(
                {"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "get_gate_status"}}
            )
            assert st is not None
            self.assertFalse(st["result"]["isError"])
            self.assertEqual(st["result"]["structuredContent"]["active_reservations_count"], 1)

            cn = srv.handle_message(
                {"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "run_preflight_canary"}}
            )
            assert cn is not None
            self.assertFalse(cn["result"]["isError"])
            self.assertEqual(cn["result"]["structuredContent"]["status"], "PASS")

    def test_mcp_stdio_framing_and_error_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(mode="enforce"),
                context_provider=_fresh_provider(),
                fsync_audit=False,
            )
            srv = AtlasMcpServer(gate)
            lines = "\n".join(
                [
                    "",
                    "{invalid json",
                    json.dumps(["not-a-dict"]),
                    json.dumps({"jsonrpc": "2.0", "id": 1}),
                    json.dumps({"jsonrpc": "2.0", "id": 2, "method": "unknown/method"}),
                    json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": "bad"}),
                    json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "get_gate_status", "arguments": "bad"}}),
                    json.dumps({"jsonrpc": "2.0", "id": 5, "method": "ping"}),
                ]
            ) + "\n"
            out = io.StringIO()
            srv.serve_stdio(io.StringIO(lines), out)
            responses = [json.loads(line) for line in out.getvalue().strip().splitlines()]
            self.assertEqual(len(responses), 7)
            self.assertEqual(responses[0]["error"]["code"], -32700)
            self.assertEqual(responses[1]["error"]["code"], -32600)
            self.assertEqual(responses[2]["error"]["code"], -32600)
            self.assertEqual(responses[3]["error"]["code"], -32601)
            self.assertEqual(responses[4]["error"]["code"], -32602)
            self.assertEqual(responses[5]["error"]["code"], -32602)
            self.assertEqual(responses[6]["result"], {})

    def test_mcp_cli_self_test(self) -> None:
        self.assertEqual(mcp_main(["--self-test"]), 0)


class TestGuardToolCallAndIntegrations(unittest.TestCase):
    def test_guard_tool_call_default_mapping_deny_raise_and_rollback(self) -> None:
        calls: list[dict] = []

        def place_order(
            symbol: str,
            side: str,
            entry_price: float,
            stop_price: float,
            notional: float,
            venue: str = "BINANCE",
            asset_class: str = "crypto",
            should_fail: bool = False,
        ) -> dict:
            if should_fail:
                raise RuntimeError("exchange down")
            calls.append({"symbol": symbol, "side": side, "notional": notional})
            return {"ok": True, "symbol": symbol}

        with tempfile.TemporaryDirectory() as td:
            gate = PreTradeRiskGate(
                data_dir=td,
                config=GateConfig.standalone_rules_only(mode="enforce", max_loss_per_trade_pct=1.0),
                context_provider=_fresh_provider(),
                fsync_audit=False,
            )
            guarded = guard_tool_call(gate, place_order, account_id="tool-acct")
            guarded_strict = guard_tool_call(gate, place_order, account_id="tool-acct", raise_on_deny=True)

            # Denied call returns structured dict and never executes broker
            r_bad = guarded(symbol="BTC/USDT", side="LONG", entry_price=999999.0, stop_price=990000.0, notional=1000.0)
            self.assertFalse(r_bad["executed"])
            self.assertEqual(len(calls), 0)

            # raise_on_deny=True raises RiskGateDenied
            with self.assertRaises(RiskGateDenied):
                guarded_strict(symbol="BTC/USDT", side="LONG", entry_price=999999.0, stop_price=990000.0, notional=1000.0)

            # Broker exception rolls back reservation
            with self.assertRaises(RuntimeError):
                guarded(symbol="BTC/USDT", side="LONG", entry_price=94100.0, stop_price=92500.0, notional=2000.0, should_fail=True)
            self.assertEqual(len(gate.active_reservations(account_id="tool-acct")), 0)

            # Valid call executes broker & holds reservation
            r_ok = guarded(symbol="BTC/USDT", side="LONG", entry_price=94100.0, stop_price=92500.0, notional=2000.0)
            self.assertTrue(r_ok["executed"])
            self.assertEqual(len(calls), 1)
            self.assertIsNotNone(r_ok["reservation_id"])
            self.assertEqual(len(gate.active_reservations(account_id="tool-acct")), 1)

    def test_ecosystem_integrations_self_tests(self) -> None:
        for fname in (
            "tradingagents_guard.py",
            "prop_firm_ftmo_guard.py",
            "langgraph_openai_tool_guard.py",
        ):
            mod = _load_integration(fname)
            self.assertEqual(mod.main(["--self-test"]), 0, f"{fname} self-test failed")


if __name__ == "__main__":
    unittest.main()
