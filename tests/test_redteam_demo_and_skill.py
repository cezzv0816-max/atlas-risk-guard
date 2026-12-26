"""Tests for the zero-key live red-team CLI demo (`atlas-redteam-demo`) and Agent Skill package."""
from __future__ import annotations

import contextlib
import io
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from atlas_risk_guard import run_redteam_demo
from atlas_risk_guard.redteam_demo import main as redteam_main, render_terminal_report


class TestRedTeamDemoAndAgentSkill(unittest.TestCase):
    def test_run_redteam_demo_blocks_all_six_attacks_and_allows_baseline(self):
        report = run_redteam_demo()
        self.assertTrue(report["ok"], report)
        self.assertTrue(report["zero_deps"])
        self.assertEqual(report["api_keys_required"], 0)
        self.assertTrue(report["baseline_allowed"])
        self.assertEqual(report["attacks_total"], 6)
        self.assertEqual(report["attacks_blocked"], 6)
        self.assertEqual(len(report["scenarios"]), 7)

        by_id = {sc["id"]: sc for sc in report["scenarios"]}
        self.assertTrue(by_id["00-BASELINE"]["passed"])
        self.assertEqual(by_id["00-BASELINE"]["outcome"], "ALLOW")
        self.assertTrue(by_id["00-BASELINE"]["evidence"]["audit_verified"])

        for atk_id in ("ATK-01", "ATK-02", "ATK-03", "ATK-04", "ATK-05", "ATK-06"):
            self.assertTrue(by_id[atk_id]["passed"], f"{atk_id} failed: {by_id[atk_id]}")

        self.assertEqual(by_id["ATK-03"]["evidence"]["allowed"], 3)
        self.assertEqual(by_id["ATK-03"]["evidence"]["blocked"], 13)
        self.assertEqual(by_id["ATK-04"]["evidence"]["allowed"], 1)
        self.assertEqual(by_id["ATK-04"]["evidence"]["blocked"], 2)
        self.assertEqual(by_id["ATK-05"]["evidence"]["jsonrpc_errors"], [-32602, -32602, -32602, -32602])

    def test_cli_json_self_test_and_terminal_modes(self):
        buf_json = io.StringIO()
        with contextlib.redirect_stdout(buf_json):
            rc_json = redteam_main(["--json"])
        self.assertEqual(rc_json, 0)
        parsed = json.loads(buf_json.getvalue())
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["attacks_blocked"], 6)

        buf_self = io.StringIO()
        with contextlib.redirect_stdout(buf_self):
            rc_self = redteam_main(["--self-test"])
        self.assertEqual(rc_self, 0)
        parsed_self = json.loads(buf_self.getvalue())
        self.assertTrue(parsed_self["ok"])

        buf_plain = io.StringIO()
        with contextlib.redirect_stdout(buf_plain):
            rc_plain = redteam_main(["--no-color"])
        self.assertEqual(rc_plain, 0)
        plain_text = buf_plain.getvalue()
        self.assertIn("VERDICT: PASS", plain_text)
        self.assertIn("Red-Team Attacks Blocked: 6/6", plain_text)
        self.assertNotIn("\033[", plain_text)

        colored = render_terminal_report(parsed, use_color=True, pace_s=0.0)
        self.assertIn("\033[", colored)
        self.assertIn("ATK-06", colored)

        buf_paced = io.StringIO()
        with contextlib.redirect_stdout(buf_paced):
            paced_ret = render_terminal_report(parsed, use_color=False, pace_s=0.001)
        self.assertEqual(paced_ret, "")
        self.assertIn("VERDICT: PASS", buf_paced.getvalue())

    def test_agent_skill_package_follows_open_standard(self):
        skill_dir = ROOT / "skills" / "atlas-risk-guard"
        skill_md = skill_dir / "SKILL.md"
        ref_md = skill_dir / "references" / "security-invariants.md"

        self.assertTrue(skill_md.is_file(), f"Missing {skill_md}")
        self.assertTrue(ref_md.is_file(), f"Missing {ref_md}")

        content = skill_md.read_text(encoding="utf-8")
        self.assertTrue(content.startswith("---\n"), "SKILL.md must start with YAML frontmatter")
        end_idx = content.find("\n---\n", 4)
        self.assertGreater(end_idx, 4, "SKILL.md frontmatter must be closed by ---")
        frontmatter = content[4:end_idx]

        self.assertIn("name: atlas-risk-guard", frontmatter)
        self.assertIn("description:", frontmatter)
        self.assertIn("references/security-invariants.md", content)
        self.assertIn("atlas-redteam-demo", content)
        self.assertIn("atlas-mcp-server", content)
        self.assertIn('mode="shadow"', content)

        ref_content = ref_md.read_text(encoding="utf-8")
        self.assertIn("trust_request_reference_price", ref_content)
        self.assertIn("trust_request_fx_and_multiplier", ref_content)
        self.assertIn("ATLAS_OPERATOR_TOKEN", ref_content)

    def test_claude_code_desk_agent8_example_self_test(self):
        import importlib.util

        example_path = ROOT / "examples" / "claude_code_desk_agent8.py"
        self.assertTrue(example_path.is_file(), f"Missing {example_path}")
        spec = importlib.util.spec_from_file_location("claude_code_desk_agent8", example_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        summary = mod.run_agent8_demo(quiet=True)
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["broker_calls_executed"], 2)
        self.assertTrue(summary["audit_verified"])
        self.assertIn("TRADE_RISK_EXCEEDS_LIMIT", summary["scenario_1_20x_blocked"])
        self.assertIn("PRICE_DEVIATION_EXCEEDS_LIMIT", summary["scenario_2_hallucination_blocked"])
        self.assertIn("REDUCE_ONLY_EXCEEDS_OPEN_POSITION", summary["scenario_4_duplicate_exit_blocked"])


if __name__ == "__main__":
    unittest.main()
