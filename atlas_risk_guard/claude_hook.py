#!/usr/bin/env python3
"""Atlas Risk Guard — Deterministic Claude Code `PreToolUse` Hook (`atlas-claude-hook`).

"CLAUDE.md is a request. A PreToolUse deny hook is a wall."

Reads a Claude Code `PreToolUse` JSON payload from `stdin`:
  - Non-trading tools (`Read`, `Edit`, `Write`, `Bash`, `get_account`, `get_positions`, ...)
    return exit code `0` immediately (<5ms) without disturbing normal coding workflows.
  - Denied operator/withdrawal tools (`withdraw*`, `reset_account`, `set_entry_pause`, ...)
    return structured Claude Code `permissionDecision: "deny"` JSON + exit code `2`.
  - Guarded order-execution tools (e.g. `mcp__alpaca__place_stock_order`, `place_order`,
    `create_order`, `open_position`) are evaluated against `PreTradeRiskGate` using
    authoritative broker context (`ATLAS_CONTEXT_FILE`) and fail closed (exit code `2`)
    on violations, missing context files, stale snapshots, or malformed JSON.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import io
import json
import os
import pathlib
import re
import sys
import tempfile
from typing import Any, Mapping, TextIO

from ._version import __version__
from .config import GateConfig
from .gate import PreTradeRiskGate
from .mcp_proxy import (
    DEFAULT_DENY_TOOL_REGEX,
    DEFAULT_GUARD_TOOL_REGEX,
    extract_order_from_tool_args,
    match_tool_policy,
)
from .server import make_json_file_context_provider


def _deny_payload(reason: str, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }
    if extra:
        out["atlas"] = extra
    return out


def _allow_payload(reason: str, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow",
            "permissionDecisionReason": reason,
        }
    }
    if extra:
        out["atlas"] = extra
    return out


def evaluate_claude_pre_tool_use(
    hook_event: Any,
    *,
    env: Mapping[str, str] | None = None,
) -> tuple[int, dict[str, Any] | None, str]:
    """Evaluate one Claude Code `PreToolUse` JSON event.

    Returns:
        `(exit_code, json_stdout_payload_or_None, stderr_message)`
        Exit code `0` allows tool execution; exit code `2` hard-blocks the tool call.
    """
    cfg_env = os.environ if env is None else env
    if not isinstance(hook_event, dict):
        msg = "ATLAS_HOOK_INVALID_EVENT_FAIL_CLOSED: stdin must be a JSON object"
        return (2, _deny_payload(msg), msg)

    tool_name = str(hook_event.get("tool_name") or "").strip()
    if not tool_name:
        return (0, None, "")

    guard_tools = {t.strip().lower() for t in cfg_env.get("ATLAS_HOOK_GUARD_TOOLS", "").split(",") if t.strip()}
    deny_tools = {t.strip().lower() for t in cfg_env.get("ATLAS_HOOK_DENY_TOOLS", "").split(",") if t.strip()}
    guard_regex_raw = cfg_env.get("ATLAS_HOOK_GUARD_REGEX", DEFAULT_GUARD_TOOL_REGEX)
    deny_regex_raw = cfg_env.get("ATLAS_HOOK_DENY_REGEX", DEFAULT_DENY_TOOL_REGEX)

    policy = match_tool_policy(
        tool_name,
        guard_tools=guard_tools,
        guard_regex=re.compile(guard_regex_raw) if guard_regex_raw else None,
        deny_tools=deny_tools,
        deny_regex=re.compile(deny_regex_raw) if deny_regex_raw else None,
    )
    if policy == "pass":
        return (0, None, "")

    if policy == "deny":
        msg = f"Atlas Risk Guard PreToolUse wall denied `{tool_name}` (TOOL_DENIED_BY_HOOK_POLICY)."
        return (2, _deny_payload(msg, {"blocked_by": ["TOOL_DENIED_BY_HOOK_POLICY"], "tool": tool_name}), msg)

    # Guarded trading tool -> Fail-Closed evaluation via PreTradeRiskGate
    context_file = cfg_env.get("ATLAS_CONTEXT_FILE", "").strip()
    if not context_file or not pathlib.Path(context_file).is_file():
        msg = (
            f"Atlas Risk Guard Fail-Closed: guarded order tool `{tool_name}` blocked because "
            "ATLAS_CONTEXT_FILE is unset or missing (BROKER_CONTEXT_FILE_MISSING_FAIL_CLOSED)."
        )
        return (
            2,
            _deny_payload(msg, {"blocked_by": ["BROKER_CONTEXT_FILE_MISSING_FAIL_CLOSED"], "tool": tool_name}),
            msg,
        )

    try:
        config_path = cfg_env.get("ATLAS_CONFIG_PATH", "").strip()
        standalone = cfg_env.get("ATLAS_STANDALONE_RULES_ONLY", "1").strip().lower() in ("1", "true", "yes")
        if config_path:
            cfg = GateConfig.load(pathlib.Path(config_path))
        elif standalone:
            cfg = GateConfig.standalone_rules_only()
        else:
            cfg = GateConfig()

        mode_override = cfg_env.get("ATLAS_GATE_MODE", "").strip().lower()
        if mode_override in ("enforce", "shadow"):
            cfg.mode = mode_override
        base_ccy = cfg_env.get("ATLAS_BASE_CCY", "").strip().upper()
        if base_ccy:
            cfg.base_ccy = base_ccy

        data_dir = cfg_env.get("ATLAS_DATA_DIR", str(pathlib.Path.home() / ".atlas-risk-guard" / "hook-data")).strip()
        provider = make_json_file_context_provider(pathlib.Path(context_file))
        gate = PreTradeRiskGate(data_dir=data_dir, config=cfg, context_provider=provider)

        tool_input = hook_event.get("tool_input")
        if tool_input is None:
            tool_input = {}
        order = extract_order_from_tool_args(
            tool_name,
            tool_input,
            locked_account_id=cfg_env.get("ATLAS_LOCKED_ACCOUNT_ID", "").strip() or None,
            default_account_id="claude-hook",
            default_venue=cfg_env.get("ATLAS_DEFAULT_VENUE", "").strip(),
            default_asset_class=cfg_env.get("ATLAS_DEFAULT_ASSET_CLASS", "").strip(),
            default_ccy=cfg.base_ccy,
        )
        verdict = gate.evaluate(order)
    except Exception as exc:
        msg = f"Atlas Risk Guard Fail-Closed error evaluating `{tool_name}`: {exc}"
        return (
            2,
            _deny_payload(msg, {"blocked_by": ["CLAUDE_HOOK_EVALUATION_ERROR_FAIL_CLOSED"], "error": str(exc)}),
            msg,
        )

    audit = verdict.get("audit") or {}
    resv = verdict.get("reservation") or {}
    if not verdict.get("allow", False):
        blocked = verdict.get("blocked_by", [])
        msg = f"Atlas Risk Guard DENIED `{tool_name}`: {', '.join(blocked)} (audit_seq={audit.get('seq')})"
        return (
            2,
            _deny_payload(
                msg,
                {
                    "decision": verdict.get("decision", "DENY"),
                    "blocked_by": blocked,
                    "audit_seq": audit.get("seq"),
                    "audit_sha256": audit.get("entry_sha256"),
                },
            ),
            msg,
        )

    reason = (
        f"Atlas Risk Guard ALLOWED `{tool_name}` (decision={verdict.get('decision')}, "
        f"audit_seq={audit.get('seq')}, reservation_id={resv.get('reservation_id')})"
    )
    return (
        0,
        _allow_payload(
            reason,
            {
                "decision": verdict.get("decision"),
                "audit_seq": audit.get("seq"),
                "reservation_id": resv.get("reservation_id"),
            },
        ),
        "",
    )


def _run_self_test() -> int:
    """Offline zero-key self-test verifying Claude Code PreToolUse hook exit codes & decisions."""
    with tempfile.TemporaryDirectory(prefix="atlas_claude_hook_") as td:
        now = datetime.now(timezone.utc).isoformat()
        ctx_path = pathlib.Path(td) / "broker_context.json"
        ctx_path.write_text(
            json.dumps(
                {
                    "status": {
                        "captured_at": now,
                        "account_ccy": "USDT",
                        "reference_prices": {"BINANCE:BTC": 94000.0},
                        "operator_summary": {
                            "account_balance": {"equity": 10000.0, "ccy": "USDT"},
                            "position_exposure": {"rows": []},
                        },
                    },
                    "news": None,
                }
            ),
            encoding="utf-8",
        )
        env = {
            "ATLAS_DATA_DIR": td,
            "ATLAS_CONTEXT_FILE": str(ctx_path),
            "ATLAS_STANDALONE_RULES_ONLY": "1",
            "ATLAS_GATE_MODE": "enforce",
            "ATLAS_BASE_CCY": "USDT",
            "ATLAS_DEFAULT_VENUE": "BINANCE",
            "ATLAS_DEFAULT_ASSET_CLASS": "crypto",
            "ATLAS_LOCKED_ACCOUNT_ID": "claude-desk",
        }

        # 1) Coding tool passes untouched
        rc1, out1, _ = evaluate_claude_pre_tool_use({"tool_name": "Read", "tool_input": {"file_path": "a.py"}}, env=env)
        assert rc1 == 0 and out1 is None

        # 2) Withdrawal/operator tool hard-denied (exit 2)
        rc2, out2, _ = evaluate_claude_pre_tool_use({"tool_name": "mcp__exch__withdraw_funds", "tool_input": {}}, env=env)
        assert rc2 == 2 and out2["hookSpecificOutput"]["permissionDecision"] == "deny"

        # 3) Missing ATLAS_CONTEXT_FILE -> Fail-Closed (exit 2)
        rc3, out3, _ = evaluate_claude_pre_tool_use(
            {"tool_name": "mcp__binance__place_order", "tool_input": {"symbol": "BTC/USDT", "side": "LONG"}},
            env={**env, "ATLAS_CONTEXT_FILE": ""},
        )
        assert rc3 == 2 and "BROKER_CONTEXT_FILE_MISSING_FAIL_CLOSED" in out3["atlas"]["blocked_by"]

        # 4) 20x leverage + forged price -> hard-denied (exit 2)
        rc4, out4, _ = evaluate_claude_pre_tool_use(
            {
                "tool_name": "mcp__binance__place_order",
                "tool_input": {
                    "symbol": "BTC/USDT",
                    "side": "LONG",
                    "entry_price": 80000.0,
                    "mark_price": 80000.0,
                    "stop_price": 78000.0,
                    "notional": 50000.0,
                },
            },
            env=env,
        )
        assert rc4 == 2 and "PRICE_DEVIATION_EXCEEDS_LIMIT" in out4["atlas"]["blocked_by"]

        # 5) Valid risk-sized trade -> allowed (exit 0)
        rc5, out5, _ = evaluate_claude_pre_tool_use(
            {
                "tool_name": "mcp__binance__place_order",
                "tool_input": {
                    "symbol": "BTC/USDT",
                    "side": "LONG",
                    "entry_price": 94000.0,
                    "stop_price": 92000.0,
                    "notional": 2000.0,
                },
            },
            env=env,
        )
        assert rc5 == 0 and out5["hookSpecificOutput"]["permissionDecision"] == "allow"

        print(
            json.dumps(
                {
                    "ok": True,
                    "version": __version__,
                    "coding_tool_passthrough": True,
                    "withdrawal_denied": True,
                    "missing_context_fail_closed": True,
                    "hostile_order_denied": True,
                    "valid_order_allowed": True,
                },
                ensure_ascii=False,
            )
        )
    return 0


def main(
    argv: list[str] | None = None,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    parser = argparse.ArgumentParser(
        prog="atlas-claude-hook",
        description="Deterministic Claude Code PreToolUse risk wall powered by Atlas Risk Guard.",
    )
    parser.add_argument("--self-test", action="store_true", help="Run offline self-test and exit 0 on pass.")
    args = parser.parse_args(argv)

    if args.self_test:
        return _run_self_test()

    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    err_stream = stderr if stderr is not None else sys.stderr

    raw = in_stream.read().strip()
    if not raw:
        return 0
    try:
        event = json.loads(raw)
    except json.JSONDecodeError as exc:
        msg = f"ATLAS_HOOK_BAD_JSON_FAIL_CLOSED: {exc.msg}"
        out_stream.write(json.dumps(_deny_payload(msg), ensure_ascii=False) + "\n")
        err_stream.write(msg + "\n")
        return 2

    rc, payload, err_msg = evaluate_claude_pre_tool_use(event)
    if payload is not None:
        out_stream.write(json.dumps(payload, ensure_ascii=False) + "\n")
    if err_msg:
        err_stream.write(err_msg + "\n")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
