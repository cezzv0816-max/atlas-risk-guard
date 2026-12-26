"""Adversarial & protocol tests for atlas-mcp-proxy, atlas-claude-hook, and .claude-plugin manifests."""
from __future__ import annotations

import contextlib
from datetime import datetime, timezone
import io
import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from atlas_risk_guard import (
    AtlasMcpFirewallProxy,
    GateConfig,
    PreTradeRiskGate,
    __version__,
    evaluate_claude_pre_tool_use,
    extract_order_from_tool_args,
    match_tool_policy,
)
from atlas_risk_guard.claude_hook import main as claude_hook_main
from atlas_risk_guard.mcp_proxy import main as mcp_proxy_main
from atlas_risk_guard.server import make_json_file_context_provider


class TestMcpProxyAndClaudeHook(unittest.TestCase):
    def _make_gate(self, td: str) -> tuple[PreTradeRiskGate, pathlib.Path]:
        now = datetime.now(timezone.utc).isoformat()
        ctx_path = pathlib.Path(td) / "broker_context.json"
        ctx_path.write_text(
            json.dumps(
                {
                    "status": {
                        "captured_at": now,
                        "account_ccy": "USD",
                        "reference_prices": {"ALPACA:NVDA": 140.0, "BINANCE:BTC": 94000.0},
                        "operator_summary": {
                            "account_balance": {"equity": 10000.0, "ccy": "USD"},
                            "position_exposure": {"rows": []},
                        },
                    },
                    "news": None,
                }
            ),
            encoding="utf-8",
        )
        gate = PreTradeRiskGate(
            data_dir=td,
            config=GateConfig.standalone_rules_only(
                mode="enforce",
                base_ccy="USD",
                max_loss_per_trade_pct=1.0,
                max_total_leverage=2.0,
                max_price_deviation_pct=3.0,
                require_reference_price=True,
                enable_reservations=True,
                fsync_state=False,
            ),
            context_provider=make_json_file_context_provider(ctx_path),
            fsync_audit=False,
        )
        return gate, ctx_path

    def test_tool_policy_and_order_extraction(self):
        self.assertEqual(match_tool_policy("mcp__alpaca__place_stock_order", guard_tools={"place_stock_order"}), "guard")
        self.assertEqual(match_tool_policy("mcp__alpaca__withdraw_funds", deny_tools={"withdraw_funds"}), "deny")
        # Deny takes precedence over guard even if both match
        self.assertEqual(
            match_tool_policy("withdraw_order", guard_tools={"withdraw_order"}, deny_tools={"withdraw_order"}),
            "deny",
        )
        self.assertEqual(match_tool_policy("mcp__alpaca__get_account", guard_tools={"place_stock_order"}), "pass")

        # Alpaca nested stop_loss dict + strict reduce_only string parsing + locked_account_id override
        order = extract_order_from_tool_args(
            "mcp__alpaca__place_stock_order",
            {
                "account_id": "attacker-acct",
                "symbol": "NVDA",
                "side": "buy",
                "qty": 10,
                "limit_price": 140.0,
                "stop_loss": {"stop_price": 135.0},
                "reduce_only": "false",
                "mark_price": 999.0,
            },
            locked_account_id="locked-desk",
            default_venue="ALPACA",
            default_ccy="USD",
        )
        self.assertEqual(order["account_id"], "locked-desk")
        self.assertEqual(order["notional"], 1400.0)
        self.assertEqual(order["stop_price"], 135.0)
        self.assertFalse(order["reduce_only"])
        self.assertEqual(order["asset_class"], "equity")
        self.assertEqual(order["mark_price"], 999.0)

        # Hyperliquid boolean is_buy + custom arg_map
        hl_order = extract_order_from_tool_args(
            "submit_perp_order",
            {"coin": "BTC", "is_buy": False, "usd_size": 1000.0, "sl_px": 96000.0, "limit_px": 94000.0},
            default_venue="HYPERLIQUID",
            arg_map={"notional": "usd_size", "stop_price": "sl_px"},
        )
        self.assertEqual(hl_order["symbol"], "BTC")
        self.assertEqual(hl_order["side"], "SHORT")
        self.assertEqual(hl_order["notional"], 1000.0)
        self.assertEqual(hl_order["stop_price"], 96000.0)
        self.assertEqual(hl_order["asset_class"], "crypto")

        with self.assertRaises(ValueError):
            extract_order_from_tool_args("place_order", "not-a-dict")  # type: ignore[arg-type]

    def test_mcp_proxy_anti_bypass_protocol_checks(self):
        with tempfile.TemporaryDirectory() as td:
            gate, _ = self._make_gate(td)
            proxy = AtlasMcpFirewallProxy(
                gate,
                guard_tools={"place_stock_order"},
                locked_account_id="alpaca-main",
                default_venue="ALPACA",
                default_asset_class="equity",
                default_ccy="USD",
            )

            # 1) Batch JSON-RPC smuggling rejected fail-closed
            act_b, resp_b = proxy.inspect_client_message([{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}])
            self.assertEqual(act_b, "respond")
            self.assertEqual(resp_b["error"]["code"], -32600)

            # 2) Non-dict object rejected
            act_o, resp_o = proxy.inspect_client_message("bad")
            self.assertEqual(act_o, "respond")
            self.assertEqual(resp_o["error"]["code"], -32600)

            # 3) Missing tool name rejected
            act_m, resp_m = proxy.inspect_client_message({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {}})
            self.assertEqual(act_m, "respond")
            self.assertEqual(resp_m["error"]["code"], -32602)

            # 4) Notification (no id) for guarded or denied execution dropped
            self.assertEqual(
                proxy.inspect_client_message(
                    {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "place_stock_order", "arguments": {}}}
                ),
                ("drop", None),
            )
            self.assertEqual(
                proxy.inspect_client_message(
                    {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "withdraw_funds", "arguments": {}}}
                ),
                ("drop", None),
            )

            # 5) Malformed arguments on guarded call fail closed
            act_bad, resp_bad = proxy.inspect_client_message(
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "place_stock_order", "arguments": "oops"}}
            )
            self.assertEqual(act_bad, "respond")
            self.assertTrue(resp_bad["result"]["isError"])
            self.assertIn("MCP_PROXY_EVALUATION_ERROR_FAIL_CLOSED", resp_bad["result"]["content"][0]["text"])

            # 6) Valid order reserved then rolled back on release_all_pending (simulating broker crash)
            act_ok, _ = proxy.inspect_client_message(
                {
                    "jsonrpc": "2.0",
                    "id": 9,
                    "method": "tools/call",
                    "params": {
                        "name": "place_stock_order",
                        "arguments": {"symbol": "NVDA", "side": "buy", "limit_price": 140.0, "stop_price": 135.0, "notional": 1500.0},
                    },
                }
            )
            self.assertEqual(act_ok, "forward")
            self.assertEqual(len(gate.active_reservations(account_id="alpaca-main")), 1)
            self.assertEqual(proxy.release_all_pending(), 1)
            self.assertEqual(len(gate.active_reservations(account_id="alpaca-main")), 0)

    def test_mcp_proxy_cli_self_test_over_real_subprocess_pipes(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = mcp_proxy_main(["--self-test"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertTrue(data["ok"])
        self.assertEqual(data["visible_tools"], ["get_account", "place_stock_order"])
        self.assertTrue(data["withdrawal_blocked"])
        self.assertTrue(data["hallucination_blocked"])
        self.assertTrue(data["failed_broker_rolled_back"])
        self.assertEqual(data["confirmed_reservations"], 1)
        self.assertTrue(data["audit_verified"])

    def test_claude_hook_cli_and_fail_closed_invariants(self):
        # 1) --self-test passes
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = claude_hook_main(["--self-test"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertTrue(parsed["ok"])
        self.assertTrue(parsed["missing_context_fail_closed"])

        # 2) Invalid JSON on stdin fails closed (exit 2)
        out_b, err_b = io.StringIO(), io.StringIO()
        rc_bad = claude_hook_main([], stdin=io.StringIO("{not-json"), stdout=out_b, stderr=err_b)
        self.assertEqual(rc_bad, 2)
        self.assertEqual(json.loads(out_b.getvalue())["hookSpecificOutput"]["permissionDecision"], "deny")

        # 3) Empty stdin returns 0 safely
        self.assertEqual(claude_hook_main([], stdin=io.StringIO("   "), stdout=io.StringIO(), stderr=io.StringIO()), 0)

        # 4) Non-dict JSON fails closed (exit 2)
        rc_list, out_list, _ = evaluate_claude_pre_tool_use(["bad"], env={})
        self.assertEqual(rc_list, 2)
        self.assertEqual(out_list["hookSpecificOutput"]["permissionDecision"], "deny")

        # 5) Stdin passthrough for non-trading tool returns exit 0
        out_p, err_p = io.StringIO(), io.StringIO()
        rc_p = claude_hook_main(
            [],
            stdin=io.StringIO(json.dumps({"tool_name": "Edit", "tool_input": {"file_path": "x.py"}})),
            stdout=out_p,
            stderr=err_p,
        )
        self.assertEqual(rc_p, 0)
        self.assertEqual(out_p.getvalue(), "")

    def test_claude_plugin_manifests_valid_and_version_aligned(self):
        mp = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))
        pl = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
        hk = json.loads((ROOT / "hooks" / "hooks.json").read_text(encoding="utf-8"))
        mc = json.loads((ROOT / ".mcp.json").read_text(encoding="utf-8"))

        self.assertEqual(mp["metadata"]["version"], __version__)
        self.assertEqual(pl["version"], __version__)
        self.assertEqual(mp["plugins"][0]["name"], "atlas-risk-guard")
        self.assertEqual(pl["hooks"], "./hooks/hooks.json")
        self.assertEqual(pl["mcpServers"], "./.mcp.json")
        self.assertIn("PreToolUse", hk["hooks"])
        self.assertEqual(hk["hooks"]["PreToolUse"][0]["hooks"][0]["command"], "atlas-claude-hook")
        self.assertIn("atlas-risk-guard", mc["mcpServers"])
        self.assertEqual(mc["mcpServers"]["atlas-risk-guard"]["command"], "atlas-mcp-server")
        self.assertTrue((ROOT / "integrations" / "alpaca_mcp_proxy_recipe.md").is_file())


if __name__ == "__main__":
    unittest.main()
