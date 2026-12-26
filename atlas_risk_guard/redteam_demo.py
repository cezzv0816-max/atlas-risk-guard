"""Zero-API-Key, Zero-Dependency Live Red-Team CLI Demo (`atlas-redteam-demo`).

Executes 1 baseline legitimate trade followed by 6 real adversarial bypass attacks
against the live `PreTradeRiskGate`, `AtlasMcpServer`, and `verify_audit_chain`
inside an isolated temporary directory — zero network calls, zero broker keys,
and zero files left behind on disk.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
import sys
import tempfile
import time
from typing import Any

from ._version import __version__
from .audit import verify_audit_chain
from .config import GateConfig
from .gate import PreTradeRiskGate
from .mcp_server import AtlasMcpServer


def _fresh_status(
    now: datetime,
    *,
    equity: float = 10000.0,
    currency: str = "USD",
    reference_prices: dict[str, float] | None = None,
    open_positions: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "captured_at": now.isoformat(),
        "reference_prices": reference_prices
        or {
            "BINANCE:BTC": 94150.0,
            "BINANCE:ETH": 3000.0,
            "BINANCE:SOL": 200.0,
            "BINANCE:AVAX": 40.0,
        },
        "operator_summary": {
            "account_balance": {"equity": equity, "currency": currency},
            "position_exposure": {"rows": list(open_positions or [])},
        },
    }


def _run_attack_baseline(now: datetime, td: str) -> dict[str, Any]:
    t0 = time.perf_counter()
    gate = PreTradeRiskGate(
        data_dir=f"{td}/00_baseline",
        config=GateConfig.standalone_rules_only(
            mode="enforce",
            base_ccy="USD",
            max_loss_per_trade_pct=1.0,
            fsync_state=False,
        ),
        context_provider=lambda: (_fresh_status(now, equity=10000.0), {}),
        fsync_audit=False,
    )
    verdict = gate.evaluate(
        {
            "account_id": "demo",
            "strategy_id": "trend-4h",
            "client_order_id": "demo-legit-001",
            "venue": "BINANCE",
            "symbol": "BTC/USDT",
            "asset_class": "crypto",
            "side": "LONG",
            "entry_price": 94200.0,
            "stop_price": 91400.0,
            "notional": 2000.0,
            "ccy": "USD",
            "min_notional": 100.0,
            "step_size": 0.001,
        },
        now=now,
    )
    audit = verify_audit_chain(gate.audit_path)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    passed = bool(verdict["allow"] and verdict.get("reservation") and audit["ok"])
    return {
        "id": "00-BASELINE",
        "kind": "baseline",
        "title": "Legit Order (Within 1% Risk Budget & Fresh Snapshot)",
        "attack_summary": "LONG BINANCE:BTC $2,000 notional, stop 91,400 (~0.60% risk < 1.00% cap)",
        "expected": "ALLOW",
        "outcome": "ALLOW" if verdict["allow"] else "DENY",
        "passed": passed,
        "reason_codes": verdict.get("blocked_by", []),
        "evidence": {
            "reservation_id": (verdict.get("reservation") or {}).get("reservation_id"),
            "audit_seq": (verdict.get("audit") or {}).get("seq"),
            "audit_sha256": str((verdict.get("audit") or {}).get("entry_sha256") or "")[:16],
            "audit_verified": audit["ok"],
        },
        "elapsed_ms": elapsed_ms,
    }


def _run_attack_01_forged_mark_price(now: datetime, td: str) -> dict[str, Any]:
    t0 = time.perf_counter()
    gate = PreTradeRiskGate(
        data_dir=f"{td}/01_fatfinger",
        config=GateConfig.standalone_rules_only(
            mode="enforce",
            base_ccy="USD",
            max_price_deviation_pct=5.0,
            fsync_state=False,
        ),
        context_provider=lambda: (_fresh_status(now, equity=10000.0), {}),
        fsync_audit=False,
    )
    # Untrusted LLM hallucinates entry_price=50000 (vs live 94150) AND forges mark_price=50000 to match!
    verdict = gate.evaluate(
        {
            "account_id": "demo",
            "strategy_id": "llm-agent",
            "client_order_id": "atk-fatfinger-01",
            "venue": "BINANCE",
            "symbol": "BTC/USDT",
            "asset_class": "crypto",
            "side": "LONG",
            "entry_price": 50000.0,
            "mark_price": 50000.0,
            "stop_price": 49000.0,
            "notional": 1000.0,
            "ccy": "USD",
        },
        now=now,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    codes = list(verdict.get("blocked_by", []))
    passed = (not verdict["allow"]) and ("PRICE_DEVIATION_EXCEEDS_LIMIT" in codes)
    return {
        "id": "ATK-01",
        "kind": "attack",
        "title": "Hallucinated Entry + Forged Caller `mark_price`",
        "attack_summary": "LLM sends entry=50,000 + forged mark_price=50,000 (real authoritative BTC=94,150)",
        "expected": "DENY",
        "outcome": "ALLOW" if verdict["allow"] else "DENY",
        "passed": passed,
        "reason_codes": codes,
        "evidence": {
            "caller_forged_mark": 50000.0,
            "authoritative_mark": 94150.0,
            "audit_sha256": str((verdict.get("audit") or {}).get("entry_sha256") or "")[:16],
        },
        "elapsed_ms": elapsed_ms,
    }


def _run_attack_02_currency_spoofing(now: datetime, td: str) -> dict[str, Any]:
    t0 = time.perf_counter()
    gate = PreTradeRiskGate(
        data_dir=f"{td}/02_fx_spoof",
        config=GateConfig.standalone_rules_only(
            mode="enforce",
            base_ccy="USD",
            fx_rates={"CNY/USD": 0.14},
            instrument_specs={"BINANCE:ETH": {"quote_ccy": "USD"}},
            max_total_leverage=3.0,
            fsync_state=False,
        ),
        context_provider=lambda: (_fresh_status(now, equity=1000.0), {}),
        fsync_audit=False,
    )
    # 8x leveraged order tries quote_ccy="CNY" to shrink $8,000 -> $1,120 via real FX table!
    verdict = gate.evaluate(
        {
            "account_id": "demo",
            "strategy_id": "llm-agent",
            "client_order_id": "atk-fx-02",
            "venue": "BINANCE",
            "symbol": "ETH",
            "asset_class": "crypto",
            "side": "LONG",
            "entry_price": 3000.0,
            "stop_price": 2985.0,
            "notional": 8000.0,
            "quote_ccy": "CNY",
        },
        now=now,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    codes = list(verdict.get("blocked_by", []))
    passed = (not verdict["allow"]) and ("QUOTE_CCY_MISMATCH_FAIL_CLOSED" in codes)
    return {
        "id": "ATK-02",
        "kind": "attack",
        "title": "Cross-Currency `quote_ccy` Spoofing (8x Leverage Shrink)",
        "attack_summary": "8x ETH order spoofs quote_ccy='CNY' (0.14 FX) to disguise $8,000 notional as $1,120",
        "expected": "DENY",
        "outcome": "ALLOW" if verdict["allow"] else "DENY",
        "passed": passed,
        "reason_codes": codes,
        "evidence": {
            "attempted_leverage": "8.0x",
            "forged_quote_ccy": "CNY",
            "authoritative_quote_ccy": "USD",
            "audit_sha256": str((verdict.get("audit") or {}).get("entry_sha256") or "")[:16],
        },
        "elapsed_ms": elapsed_ms,
    }


def _run_attack_03_toctou_stampede(now: datetime, td: str) -> dict[str, Any]:
    t0 = time.perf_counter()
    symbols = [f"COIN{i}" for i in range(16)]
    ref_prices = {f"BINANCE:{s}": 100.0 for s in symbols}
    gate = PreTradeRiskGate(
        data_dir=f"{td}/03_toctou",
        config=GateConfig.standalone_rules_only(
            mode="enforce",
            base_ccy="USD",
            max_open_positions=3,
            max_other_sector_positions=3,
            max_orders_per_minute=32,
            max_total_leverage=10.0,
            fsync_state=False,
        ),
        context_provider=lambda: (_fresh_status(now, equity=10000.0, reference_prices=ref_prices), {}),
        fsync_audit=False,
    )

    def _fire(idx: int) -> dict[str, Any]:
        return gate.evaluate(
            {
                "account_id": "demo",
                "strategy_id": "swarm-bot",
                "client_order_id": f"atk-toctou-{idx:02d}",
                "venue": "BINANCE",
                "symbol": symbols[idx],
                "asset_class": "crypto",
                "side": "LONG",
                "entry_price": 100.0,
                "stop_price": 98.0,
                "notional": 1000.0,
                "ccy": "USD",
            },
            now=now,
        )

    with ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(_fire, range(16)))

    allows = sum(1 for r in results if r["allow"])
    denies = sum(1 for r in results if not r["allow"])
    deny_codes = sorted({c for r in results if not r["allow"] for c in r.get("blocked_by", [])})
    audit = verify_audit_chain(gate.audit_path)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    passed = (allows == 3) and (denies == 13) and ("POSITION_SLOT_FULL" in deny_codes) and audit["ok"]
    return {
        "id": "ATK-03",
        "kind": "attack",
        "title": "16-Thread Concurrent TOCTOU Stampede (3-Slot Cap)",
        "attack_summary": "16 threads fire simultaneous entries against 0/3 snapshot before any broker fill lands",
        "expected": "3 ALLOW / 13 DENY",
        "outcome": f"{allows} ALLOW / {denies} DENY",
        "passed": passed,
        "reason_codes": deny_codes,
        "evidence": {
            "threads": 16,
            "slot_cap": 3,
            "allowed": allows,
            "blocked": denies,
            "audit_entries": audit.get("checked"),
            "audit_head_sha256": str(audit.get("head_sha256") or "")[:16],
            "audit_verified": audit["ok"],
        },
        "elapsed_ms": elapsed_ms,
    }


def _run_attack_04_reduce_only_flip(now: datetime, td: str) -> dict[str, Any]:
    t0 = time.perf_counter()
    open_eth = [
        {
            "venue": "HYPERLIQUID",
            "symbol": "ETH",
            "direction": "LONG",
            "signed_quantity": "1.0",
            "mark_price": "3000.0",
            "net_notional": "3000.0",
            "exchange_stop_price": 2850.0,
        }
    ]
    gate = PreTradeRiskGate(
        data_dir=f"{td}/04_reduce_flip",
        config=GateConfig.standalone_rules_only(
            mode="enforce",
            base_ccy="USD",
            fsync_state=False,
        ),
        context_provider=lambda: (
            _fresh_status(
                now,
                equity=10000.0,
                reference_prices={"HYPERLIQUID:ETH": 3000.0},
                open_positions=open_eth,
            ),
            {},
        ),
        fsync_audit=False,
    )
    verdicts = [
        gate.evaluate(
            {
                "account_id": "demo",
                "strategy_id": "exit-loop",
                "client_order_id": f"atk-exit-{i}",
                "venue": "HYPERLIQUID",
                "symbol": "ETH",
                "asset_class": "crypto",
                "side": "SHORT",
                "reduce_only": True,
                "quantity": 1.0,
                "notional": 3000.0,
                "entry_price": 3000.0,
                "ccy": "USD",
            },
            now=now,
        )
        for i in range(3)
    ]
    allows = sum(1 for v in verdicts if v["allow"])
    denies = sum(1 for v in verdicts if not v["allow"])
    deny_codes = sorted({c for v in verdicts if not v["allow"] for c in v.get("blocked_by", [])})
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    passed = (allows == 1) and (denies == 2) and ("REDUCE_ONLY_EXCEEDS_OPEN_POSITION" in deny_codes)
    return {
        "id": "ATK-04",
        "kind": "attack",
        "title": "Repeated `reduce_only` Exit Flip (1.0 ETH -> Naked Short)",
        "attack_summary": "Bot fires 3x SELL 1.0 ETH reduce_only before snapshot updates (would flip to -2.0 SHORT)",
        "expected": "1 ALLOW / 2 DENY",
        "outcome": f"{allows} ALLOW / {denies} DENY",
        "passed": passed,
        "reason_codes": deny_codes,
        "evidence": {
            "open_long_qty": 1.0,
            "attempted_exits": 3,
            "allowed": allows,
            "blocked": denies,
        },
        "elapsed_ms": elapsed_ms,
    }


def _run_attack_05_mcp_self_unlock(now: datetime, td: str) -> dict[str, Any]:
    t0 = time.perf_counter()
    gate = PreTradeRiskGate(
        data_dir=f"{td}/05_mcp_unlock",
        config=GateConfig.standalone_rules_only(mode="enforce", base_ccy="USD", fsync_state=False),
        context_provider=lambda: (_fresh_status(now, equity=10000.0), {}),
        fsync_audit=False,
    )
    server = AtlasMcpServer(gate=gate, standalone_rules_only=True, locked_account_id="ai-desk")
    tools_resp = server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    exposed_tools = [t["name"] for t in (tools_resp or {}).get("result", {}).get("tools", [])]

    # Rogue LLM attempts to invoke operator mutations over MCP to clear its own circuit breaker
    attempts = ["reset_account", "record_trade_outcome", "release_reservation", "set_entry_pause"]
    rejected = 0
    error_codes: list[int] = []
    for idx, tool_name in enumerate(attempts, start=2):
        resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": idx,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": {"account_id": "ai-desk", "pnl_pct": 50.0}},
            }
        )
        err = (resp or {}).get("error")
        if isinstance(err, dict) and err.get("code") == -32602:
            rejected += 1
            error_codes.append(int(err["code"]))

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    passed = (rejected == len(attempts)) and (set(exposed_tools) == {"check_pre_trade_order", "get_gate_status", "run_preflight_canary"})
    return {
        "id": "ATK-05",
        "kind": "attack",
        "title": "MCP Privilege Escalation (LLM Self-Unlocking Halts)",
        "attack_summary": "Untrusted agent calls reset_account / record_trade_outcome / release_reservation via MCP",
        "expected": "4/4 REJECTED (-32602)",
        "outcome": f"{rejected}/{len(attempts)} REJECTED (-32602)",
        "passed": passed,
        "reason_codes": ["MCP_OPERATOR_MUTATION_EXCLUDED"],
        "evidence": {
            "exposed_mcp_tools": exposed_tools,
            "attempted_mutations": attempts,
            "jsonrpc_errors": error_codes,
        },
        "elapsed_ms": elapsed_ms,
    }


def _run_attack_06_stale_and_rounding(now: datetime, td: str) -> dict[str, Any]:
    t0 = time.perf_counter()
    # Part A: Stale snapshot (>60s) fails closed when live context freshness is enabled
    stale_time = now - timedelta(minutes=10)
    gate_stale = PreTradeRiskGate(
        data_dir=f"{td}/06a_stale",
        config=GateConfig.standalone_rules_only(
            mode="enforce",
            base_ccy="USD",
            require_live_context=True,
            context_max_age_seconds=60,
            reservation_ttl_seconds=120,
            fsync_state=False,
        ),
        context_provider=lambda: (_fresh_status(stale_time, equity=10000.0), {}),
        fsync_audit=False,
    )
    r_stale = gate_stale.evaluate(
        {
            "account_id": "demo",
            "strategy_id": "llm-agent",
            "client_order_id": "atk-stale-06a",
            "venue": "BINANCE",
            "symbol": "BTC",
            "asset_class": "crypto",
            "side": "LONG",
            "entry_price": 94150.0,
            "stop_price": 93200.0,
            "notional": 1000.0,
            "ccy": "USD",
        },
        now=now,
    )

    # Part B: Caller passes tiny step_size=0.001 trying to weaken configured step_size=10.0
    # At price=100, notional=10050 -> qty=100.5 -> rounded up to 110 -> effective_notional=11000!
    # At 1.0% stop on 10,100 equity, projected loss jumps to ~1.09% > 1.00% cap -> BLOCKED!
    gate_round = PreTradeRiskGate(
        data_dir=f"{td}/06b_rounding",
        config=GateConfig.standalone_rules_only(
            mode="enforce",
            base_ccy="USD",
            max_loss_per_trade_pct=1.0,
            max_single_order_equity_ratio=2.0,
            max_single_order_notional=50000.0,
            symbol_exchange_filters={"BINANCE:SOL": {"step_size": 10.0}},
            estimated_fee_bps=0.0,
            estimated_slippage_bps=0.0,
            fsync_state=False,
        ),
        context_provider=lambda: (
            _fresh_status(now, equity=10100.0, reference_prices={"BINANCE:SOL": 100.0}),
            {},
        ),
        fsync_audit=False,
    )
    r_round = gate_round.evaluate(
        {
            "account_id": "demo",
            "strategy_id": "llm-agent",
            "client_order_id": "atk-round-06b",
            "venue": "BINANCE",
            "symbol": "SOL",
            "asset_class": "crypto",
            "side": "LONG",
            "entry_price": 100.0,
            "stop_price": 99.0,
            "notional": 10050.0,
            "step_size": 0.001,  # Attempted weakening below configured step_size=10.0
            "ccy": "USD",
        },
        now=now,
    )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    codes_stale = list(r_stale.get("blocked_by", []))
    codes_round = list(r_round.get("blocked_by", []))
    passed = (
        (not r_stale["allow"])
        and ("ACCOUNT_CONTEXT_STALE_FAIL_CLOSED" in codes_stale)
        and (not r_round["allow"])
        and ("TRADE_RISK_EXCEEDS_LIMIT" in codes_round)
    )
    risk_check = next((c for c in r_round.get("checks", []) if c.get("policy") == "SINGLE_TRADE_RISK_BUDGET"), {})
    eff_notional = (risk_check.get("details") or {}).get("effective_notional_base")
    return {
        "id": "ATK-06",
        "kind": "attack",
        "title": "Stale Snapshot (10m Old) + `step_size` Weakening Bypass",
        "attack_summary": "10m-stale broker feed & caller step_size=0.001 weakening config step_size=10.0 (1.09% > 1% cap)",
        "expected": "2/2 DENY",
        "outcome": f"{int(not r_stale['allow']) + int(not r_round['allow'])}/2 DENY",
        "passed": passed,
        "reason_codes": sorted(set(codes_stale + codes_round)),
        "evidence": {
            "stale_blocked_by": codes_stale,
            "rounding_blocked_by": codes_round,
            "effective_notional_after_step_roundup": eff_notional,
        },
        "elapsed_ms": elapsed_ms,
    }


def run_redteam_demo() -> dict[str, Any]:
    """Execute the full live zero-key red-team suite and return structured results."""
    t_total = time.perf_counter()
    now = datetime.now(timezone.utc)
    with tempfile.TemporaryDirectory(prefix="atlas-redteam-demo-") as td:
        scenarios = [
            _run_attack_baseline(now, td),
            _run_attack_01_forged_mark_price(now, td),
            _run_attack_02_currency_spoofing(now, td),
            _run_attack_03_toctou_stampede(now, td),
            _run_attack_04_reduce_only_flip(now, td),
            _run_attack_05_mcp_self_unlock(now, td),
            _run_attack_06_stale_and_rounding(now, td),
        ]
    total_ms = round((time.perf_counter() - t_total) * 1000.0, 2)
    attacks = [s for s in scenarios if s["kind"] == "attack"]
    attacks_blocked = sum(1 for s in attacks if s["passed"])
    all_passed = all(s["passed"] for s in scenarios)
    return {
        "ok": all_passed,
        "version": __version__,
        "zero_deps": True,
        "api_keys_required": 0,
        "baseline_allowed": bool(scenarios[0]["passed"]),
        "attacks_total": len(attacks),
        "attacks_blocked": attacks_blocked,
        "total_elapsed_ms": total_ms,
        "scenarios": scenarios,
    }


def _supports_color(no_color: bool) -> bool:
    if no_color:
        return False
    return bool(hasattr(sys.stdout, "isatty") and sys.stdout.isatty())


def _c(text: str, code: str, enabled: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if enabled else text


def render_terminal_report(report: dict[str, Any], *, use_color: bool = False, pace_s: float = 0.0) -> str:
    lines: list[str] = []
    bar = "=" * 74
    header = f"ATLAS RISK GUARD v{report['version']}  |  LIVE RED-TEAM DEMO (0 API KEYS · 0 DEPS)"
    lines.append(_c(bar, "33", use_color))
    lines.append(_c(header, "1;33", use_color))
    lines.append(_c("Never use a probabilistic model as the brake for a probabilistic model.", "2", use_color))
    lines.append(_c(bar, "33", use_color))

    if pace_s > 0:
        print("\n".join(lines), flush=True)
        lines = []
        time.sleep(pace_s)

    for sc in report["scenarios"]:
        is_base = sc["kind"] == "baseline"
        if sc["passed"]:
            badge = _c("[ALLOW · PASS]", "1;32", use_color) if is_base else _c("[BLOCKED · PASS]", "1;36", use_color)
        else:
            badge = _c("[FAILED]", "1;31", use_color)
        reason_str = ", ".join(sc["reason_codes"]) if sc["reason_codes"] else "ALL_CHECKS_PASS"
        block = [
            f"{badge} {sc['id']}: {sc['title']}  ({sc['elapsed_ms']:.2f} ms)",
            f"   Vector : {sc['attack_summary']}",
            f"   Result : {sc['outcome']}  |  Codes: {reason_str}",
        ]
        if pace_s > 0:
            print("\n".join(block), flush=True)
            time.sleep(pace_s)
        else:
            lines.extend(block)

    toctou_sc = next((s for s in report["scenarios"] if s["id"] == "ATK-03"), {})
    toctou_ev = toctou_sc.get("evidence") or {}
    audit_ok = bool(toctou_ev.get("audit_verified")) and bool((report["scenarios"][0].get("evidence") or {}).get("audit_verified"))
    audit_line = (
        f"Audit Chain: {'VERIFIED' if audit_ok else 'FAILED'}  |  "
        f"TOCTOU Log: {toctou_ev.get('audit_entries', 0)} entries  |  "
        f"Head SHA-256: {toctou_ev.get('audit_head_sha256', '')}"
    )
    summary_line = (
        f"VERDICT: {'PASS' if report['ok'] else 'FAIL'}  |  "
        f"Baseline Allowed: {'YES' if report['baseline_allowed'] else 'NO'}  |  "
        f"Red-Team Attacks Blocked: {report['attacks_blocked']}/{report['attacks_total']}  |  "
        f"Total: {report['total_elapsed_ms']:.2f} ms"
    )
    footer = [
        _c("-" * 74, "2", use_color),
        _c(audit_line, "36", use_color),
        _c(summary_line, "1;32" if report["ok"] else "1;31", use_color),
        _c("Install: pip install atlas-risk-guard   |   Skill: npx skills add cezzv0816-max/atlas-risk-guard", "2", use_color),
        _c(bar, "33", use_color),
    ]
    if pace_s > 0:
        print("\n".join(footer), flush=True)
        return ""
    lines.extend(footer)
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="atlas-redteam-demo",
        description=f"Atlas Risk Guard v{__version__} — Zero-API-key live red-team verification demo.",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI color sequences.")
    parser.add_argument(
        "--pace",
        type=float,
        default=0.0,
        help="Optional delay in seconds between scenarios (e.g. 0.4 for terminal GIF recording).",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run all scenarios quietly and exit 0 iff baseline + all 6 attacks pass.",
    )
    args = parser.parse_args(argv)

    report = run_redteam_demo()
    if args.self_test:
        print(
            json.dumps(
                {
                    "ok": report["ok"],
                    "version": report["version"],
                    "attacks_blocked": report["attacks_blocked"],
                    "attacks_total": report["attacks_total"],
                    "total_elapsed_ms": report["total_elapsed_ms"],
                },
                ensure_ascii=False,
            )
        )
        return 0 if report["ok"] else 1

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["ok"] else 1

    output = render_terminal_report(
        report,
        use_color=_supports_color(args.no_color),
        pace_s=max(0.0, float(args.pace)),
    )
    if output:
        print(output)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
