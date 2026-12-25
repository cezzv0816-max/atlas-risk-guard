#!/usr/bin/env python3
"""Atlas Risk Guard v2.0 — Read-Only Shadow & Pre-Trade Audit Diagnostic Report Generator."""
from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import html
import json
import pathlib
import sys
from typing import Any

from .audit import verify_audit_chain
from .models import parse_iso_utc, sanitize_id

REPORT_SCHEMA = "atlas_audit_report_v2"


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
    return sorted_vals[idx]


def build_audit_report(
    audit_path: pathlib.Path | str,
    *,
    account_id: str | None = None,
    strategy_id: str | None = None,
    allow_truncated_head: bool = False,
    hmac_key: str | bytes | None = None,
) -> dict[str, Any]:
    p = pathlib.Path(audit_path)
    chain = verify_audit_chain(p, allow_truncated_head=allow_truncated_head, hmac_key=hmac_key)
    acct_filter = sanitize_id(account_id, "") if account_id else ""
    strat_filter = sanitize_id(strategy_id, "") if strategy_id else ""

    rows: list[dict[str, Any]] = []
    if p.exists():
        for raw in p.read_text(encoding="utf-8", errors="replace").splitlines():
            raw = raw.strip()
            if not raw:
                continue
            try:
                rec = json.loads(raw)
            except ValueError:
                continue
            if acct_filter and rec.get("account_id") != acct_filter:
                continue
            if strat_filter and rec.get("strategy_id") != strat_filter:
                continue
            rows.append(rec)

    total = len(rows)
    allow_cnt = deny_cnt = shadow_allow_cnt = sys_err_cnt = would_block_cnt = 0
    latencies: list[float] = []
    timestamps: list[datetime] = []
    accounts: set[str] = set()
    strategies: set[str] = set()
    symbols: set[str] = set()
    modes: dict[str, int] = {}
    policy_counts: dict[tuple[str, str], int] = {}
    symbol_stats: dict[str, dict[str, Any]] = {}
    wide_stops: list[dict[str, Any]] = []

    for rec in rows:
        dec = str(rec.get("decision") or "")
        otype = str(rec.get("outcome_type") or "")
        mode = str(rec.get("mode") or "enforce")
        modes[mode] = modes.get(mode, 0) + 1

        if otype == "SYSTEM_ERROR" or dec == "ERROR":
            sys_err_cnt += 1
        elif dec in ("ALLOW", "IDEMPOTENT_ALLOW"):
            allow_cnt += 1
        elif dec == "SHADOW_ALLOW":
            shadow_allow_cnt += 1
        else:
            deny_cnt += 1

        wb = bool(rec.get("would_block"))
        if wb:
            would_block_cnt += 1

        lat = rec.get("latency_ms")
        if isinstance(lat, (int, float)):
            latencies.append(float(lat))

        dt = parse_iso_utc(rec.get("checked_at"))
        if dt:
            timestamps.append(dt)

        acct = str(rec.get("account_id") or "default")
        strat = str(rec.get("strategy_id") or "default")
        sym = str(rec.get("instrument") or rec.get("symbol") or "UNKNOWN")
        accounts.add(acct)
        strategies.add(strat)
        symbols.add(sym)

        st = symbol_stats.setdefault(sym, {"symbol": sym, "total": 0, "would_block": 0, "codes": {}})
        st["total"] += 1
        if wb:
            st["would_block"] += 1

        for v in (rec.get("violations") or []):
            if not isinstance(v, dict):
                continue
            pol = str(v.get("policy") or "UNKNOWN")
            code = str(v.get("code") or "UNKNOWN")
            policy_counts[(pol, code)] = policy_counts.get((pol, code), 0) + 1
            st["codes"][code] = st["codes"].get(code, 0) + 1
            det = v.get("details") if isinstance(v.get("details"), dict) else {}
            if code == "FINAL_STOP_DISTANCE_INVALID" and isinstance(det.get("stop_pct"), (int, float)):
                wide_stops.append({
                    "seq": (rec.get("audit") or {}).get("seq"),
                    "checked_at": rec.get("checked_at"),
                    "account_id": acct,
                    "strategy_id": strat,
                    "symbol": sym,
                    "side": rec.get("side"),
                    "stop_pct": round(float(det["stop_pct"]), 2),
                    "max_stop_pct": round(float(det.get("max_stop_pct", 0.0)), 2),
                    "decision": dec,
                })

    latencies.sort()
    timestamps.sort()
    first_ts = timestamps[0].isoformat() if timestamps else None
    last_ts = timestamps[-1].isoformat() if timestamps else None
    span_hours = round((timestamps[-1] - timestamps[0]).total_seconds() / 3600.0, 2) if len(timestamps) >= 2 else 0.0

    total_violations = sum(policy_counts.values())
    by_policy = [
        {
            "policy": pol,
            "code": code,
            "count": cnt,
            "share_pct": round((cnt / total_violations) * 100.0, 1) if total_violations else 0.0,
        }
        for (pol, code), cnt in sorted(policy_counts.items(), key=lambda kv: (-kv[1], kv[0][0], kv[0][1]))
    ]
    by_symbol = [
        {
            "symbol": sym,
            "total": st["total"],
            "would_block": st["would_block"],
            "block_rate_pct": round((st["would_block"] / st["total"]) * 100.0, 1) if st["total"] else 0.0,
            "top_code": max(st["codes"].items(), key=lambda x: x[1])[0] if st["codes"] else "PASS",
        }
        for sym, st in sorted(symbol_stats.items(), key=lambda kv: (-kv[1]["would_block"], -kv[1]["total"], kv[0]))
    ]
    wide_stops.sort(key=lambda x: (-x["stop_pct"], str(x.get("seq") or "")))

    core: dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "filters": {"account_id": acct_filter or None, "strategy_id": strat_filter or None},
        "chain": chain,
        "window": {"first_ts": first_ts, "last_ts": last_ts, "span_hours": span_hours},
        "summary": {
            "total_checks": total,
            "allow_count": allow_cnt,
            "deny_count": deny_cnt,
            "shadow_allow_count": shadow_allow_cnt,
            "system_error_count": sys_err_cnt,
            "would_block_count": would_block_cnt,
            "would_block_rate_pct": round((would_block_cnt / total) * 100.0, 2) if total else 0.0,
            "avg_latency_ms": round(sum(latencies) / len(latencies), 3) if latencies else 0.0,
            "p95_latency_ms": round(_percentile(latencies, 95.0), 3) if latencies else 0.0,
            "modes": modes,
            "accounts": sorted(accounts),
            "strategies": sorted(strategies),
            "symbols_touched": len(symbols),
        },
        "by_policy": by_policy,
        "by_symbol": by_symbol[:20],
        "top_wide_stops": wide_stops[:5],
    }
    core["report_sha256"] = hashlib.sha256(
        json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    return core


def render_markdown_report(report: dict[str, Any]) -> str:
    ch = report["chain"]
    sm = report["summary"]
    win = report["window"]
    trust = ch.get("trust_model", "LOCAL_HASH_CHAIN_ONLY")
    chain_badge = f"VERIFIED ({ch['checked']} entries, seq {ch['first_seq']}..{ch['last_seq']}, {trust})" if ch["ok"] else f"FAILED ({ch['error']})"
    lines = [
        "# Atlas Risk Guard — Pre-Trade & Shadow Risk Audit Report",
        "",
        f"> **Chain Integrity**: `{chain_badge}`  ",
        f"> **Report SHA-256**: `{report['report_sha256'][:16]}` · **Window**: `{win['first_ts'] or 'N/A'}` → `{win['last_ts'] or 'N/A'}` ({win['span_hours']}h)  ",
        "",
        "| Metric | Value |",
        "|---|---:|",
        f"| Total Evaluations | `{sm['total_checks']}` |",
        f"| Passes (`ALLOW` / `IDEMPOTENT_ALLOW`) | `{sm['allow_count']}` |",
        f"| Hard Blocks (`DENY`) | `{sm['deny_count']}` |",
        f"| Shadow Would-Blocks (`SHADOW_ALLOW`) | `{sm['shadow_allow_count']}` |",
        f"| System Errors (`SYSTEM_ERROR`) | `{sm['system_error_count']}` |",
        f"| Latency (Avg / P95) | `{sm['avg_latency_ms']} ms` / `{sm['p95_latency_ms']} ms` |",
        "",
    ]
    if report["by_policy"]:
        lines.extend(["## Rule Breakdown", "", "| Policy | Code | Hits | Share |", "|---|---|---:|---:|"])
        for row in report["by_policy"]:
            lines.append(f"| `{row['policy']}` | `{row['code']}` | {row['count']} | {row['share_pct']}% |")
    return "\n".join(lines) + "\n"


def render_html_report(report: dict[str, Any]) -> str:
    ch = report["chain"]
    sm = report["summary"]
    win = report["window"]
    ok_cls = "ok" if ch["ok"] else "bad"
    chain_txt = (
        f"VERIFIED · {ch['checked']} entries (seq {ch['first_seq']}..{ch['last_seq']}, {ch.get('trust_model')})"
        if ch["ok"]
        else f"FAILED · {ch['error']}"
    )
    pol_rows = "".join(
        f"<tr><td><code>{html.escape(str(r['policy']))}</code></td><td><code>{html.escape(str(r['code']))}</code></td>"
        f"<td class='num'>{int(r['count'])}</td><td class='num'>{float(r['share_pct']):.1f}%</td></tr>"
        for r in report["by_policy"]
    ) or "<tr><td colspan='4'>No violations recorded.</td></tr>"
    ws_rows = "".join(
        f"<tr><td class='num'>#{html.escape(str(w.get('seq')))}</td><td><code>{html.escape(str(w['symbol']))}</code></td>"
        f"<td>{html.escape(str(w['side']))}</td><td class='num'>{float(w['stop_pct']):.2f}%</td>"
        f"<td class='num'>{float(w['max_stop_pct']):.2f}%</td><td><code>{html.escape(str(w['decision']))}</code></td></tr>"
        for w in report["top_wide_stops"]
    ) or "<tr><td colspan='6'>No wide-stop violations recorded.</td></tr>"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8" /><title>Atlas Risk Guard Audit Report</title>
<style>body{{margin:0;padding:24px;background:#0b1018;color:#e6edf7;font-family:system-ui,sans-serif}}
.wrap{{max-width:920px;margin:0 auto}}table{{width:100%;border-collapse:collapse;margin:12px 0}}
th,td{{padding:7px 8px;border-bottom:1px solid #223047;text-align:left}}td.num,th.num{{text-align:right;font-family:monospace}}
.ok{{color:#6ce0c2}}.bad{{color:#ff8f85}}</style></head>
<body><div class="wrap"><h1>Atlas Risk Guard — Audit Report</h1>
<p class="{ok_cls}">{html.escape(chain_txt)}</p>
<p>Window: {html.escape(str(win['first_ts'] or 'N/A'))} → {html.escape(str(win['last_ts'] or 'N/A'))} | Total: {int(sm['total_checks'])} | Denied: {int(sm['deny_count'])} | Shadow: {int(sm['shadow_allow_count'])}</p>
<h2>Rule Breakdown</h2><table><thead><tr><th>Policy</th><th>Code</th><th class="num">Hits</th><th class="num">Share</th></tr></thead><tbody>{pol_rows}</tbody></table>
<h2>Top Wide Stops</h2><table><thead><tr><th class="num">Seq</th><th>Instrument</th><th>Side</th><th class="num">Stop</th><th class="num">Cap</th><th>Decision</th></tr></thead><tbody>{ws_rows}</tbody></table>
</div></body></html>
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate Markdown/HTML/JSON audit report from pre_trade_audit.jsonl.")
    parser.add_argument("path", nargs="?", default="data/pre_trade_audit.jsonl")
    parser.add_argument("--format", choices=("md", "html", "json"), default="md")
    parser.add_argument("--out", default="")
    parser.add_argument("--account-id", default=None)
    parser.add_argument("--strategy-id", default=None)
    parser.add_argument("--allow-truncated-head", action="store_true")
    parser.add_argument("--hmac-key", default=None)
    args = parser.parse_args(argv)

    rep = build_audit_report(
        args.path, account_id=args.account_id, strategy_id=args.strategy_id,
        allow_truncated_head=args.allow_truncated_head, hmac_key=args.hmac_key,
    )
    rendered = (
        json.dumps(rep, ensure_ascii=False, indent=2)
        if args.format == "json"
        else (render_html_report(rep) if args.format == "html" else render_markdown_report(rep))
    )
    if args.out:
        out_p = pathlib.Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(rendered, encoding="utf-8")
    else:
        print(rendered)
    return 0 if rep["chain"].get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
