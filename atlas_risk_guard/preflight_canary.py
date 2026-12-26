#!/usr/bin/env python3
"""Atlas Risk Guard — Read-Only Pre-Flight Canary Probe (zero orders, zero audit mutation)."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import math
import os
import pathlib
import sys
import tempfile
from typing import Any

from .audit import verify_audit_chain
from .config import GateConfig
from .entry_pause import read_entry_pause
from .gate import PreTradeRiskGate

CANARY_SCHEMA = "atlas_preflight_canary_v2"

_SYNTHETIC_PROBES = (
    ("crypto", {"venue": "BINANCE", "symbol": "BTC/USDT", "asset_class": "crypto", "side": "LONG", "entry_price": 94000.0, "stop_price": 91000.0, "notional": 150.0, "equity": 1000.0, "open_positions": []}),
    ("futures", {"venue": "CME", "symbol": "MNQ", "asset_class": "futures", "side": "LONG", "entry_price": 21000.0, "stop_price": 20790.0, "quantity": 1, "contract_multiplier": 2.0, "equity": 50000.0, "open_positions": []}),
    ("equity", {"venue": "NASDAQ", "symbol": "AAPL", "asset_class": "equity", "side": "LONG", "entry_price": 230.0, "stop_price": 223.0, "notional": 150.0, "equity": 1000.0, "open_positions": []}),
)


def _atomic_write_json(path: pathlib.Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    body = json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2).encode("utf-8") + b"\n"
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".preflight-canary-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(body)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, str(path))
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def run_preflight_canary(
    gate: PreTradeRiskGate,
    *,
    output_path: pathlib.Path | str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    now_dt = now.astimezone(timezone.utc) if isinstance(now, datetime) else datetime.now(timezone.utc)
    failures: list[str] = []

    cfg = gate.active_config()
    cfg_ok = cfg.config_error is None
    if not cfg_ok:
        failures.append(f"CONFIG_INVALID:{cfg.config_error}")

    chain = verify_audit_chain(gate.audit_path, hmac_key=gate._hmac_key)
    chain_ok = bool(chain.get("ok"))
    if not chain_ok:
        failures.append(f"AUDIT_CHAIN_BROKEN:{chain.get('error')}")

    ep = read_entry_pause(path=gate.entry_pause_path, data_dir=gate.data_dir, now=now_dt)
    ep_ok = ep.get("status") != "INVALID_FAIL_CLOSED"
    if not ep_ok:
        failures.append(f"ENTRY_PAUSE_INVALID:{ep.get('reason')}")

    ctx_ok = True
    ctx_detail = "ok"
    needs_live_ctx = (
        cfg_ok
        and cfg.require_live_context
        and (cfg.fomc_blackout_enabled or cfg.earnings_guard_enabled or cfg.news_veto_enabled)
    )
    if gate._context_provider is None:
        if needs_live_ctx:
            ctx_ok = False
            ctx_detail = "missing_context_provider_for_enabled_macro_news_guards"
            failures.append("CONTEXT_PROVIDER_MISSING_FAIL_CLOSED")
        else:
            ctx_detail = "standalone_rules_only"
    else:
        try:
            st, nw = gate._extract_live_context()
            max_age = cfg.context_max_age_seconds if (cfg_ok and cfg.context_max_age_seconds > 0) else 600.0
            enforce_ts = cfg_ok and cfg.require_live_context and cfg.context_max_age_seconds > 0
            st_age = gate._status_age_seconds(st, now_dt)
            nw_age = gate._news_age_seconds(nw, now_dt)
            issues: list[str] = []
            if enforce_ts and st_age is None:
                issues.append("ACCOUNT_CONTEXT_TIMESTAMP_MISSING")
            elif st_age is not None and st_age > max_age:
                issues.append(f"ACCOUNT_CONTEXT_STALE:age={'skew' if math.isinf(st_age) else int(st_age)}s")
            if needs_live_ctx:
                if enforce_ts and nw_age is None:
                    issues.append("NEWS_CONTEXT_TIMESTAMP_MISSING")
                elif nw_age is not None and nw_age > max_age:
                    issues.append(f"NEWS_CONTEXT_STALE:age={'skew' if math.isinf(nw_age) else int(nw_age)}s")
            if issues:
                ctx_ok = False
                ctx_detail = "; ".join(issues)
                failures.extend(issues)
        except Exception as exc:
            ctx_ok = False
            ctx_detail = f"{type(exc).__name__}: {exc}"
            failures.append(f"CONTEXT_PROVIDER_ERROR:{type(exc).__name__}")

    tracks: dict[str, str] = {}
    probe_details: dict[str, Any] = {}
    for track_name, sample in _SYNTHETIC_PROBES:
        try:
            verdict = gate.evaluate(dict(sample, account_id="preflight-canary", strategy_id=track_name), dry_run=True)
            otype = verdict.get("outcome_type")
            if otype == "SYSTEM_ERROR":
                tracks[track_name] = "DEGRADED"
                failures.append(f"TRACK_{track_name.upper()}_SYSTEM_ERROR:{','.join(verdict.get('blocked_by') or [])}")
            else:
                tracks[track_name] = "PAUSED_INFO" if ep.get("active") and ep_ok else "READY"
            probe_details[track_name] = {
                "decision": verdict.get("decision"),
                "outcome_type": otype,
                "blocked_by": verdict.get("blocked_by") or [],
                "latency_ms": verdict.get("latency_ms"),
            }
        except Exception as exc:
            tracks[track_name] = "DEGRADED"
            failures.append(f"TRACK_{track_name.upper()}_EXCEPTION:{type(exc).__name__}")
            probe_details[track_name] = {"error": f"{type(exc).__name__}: {exc}"}

    report: dict[str, Any] = {
        "schema": CANARY_SCHEMA,
        "checked_at": now_dt.isoformat(),
        "status": "PASS" if not failures else "FAIL",
        "failure_count": len(failures),
        "failures": failures,
        "tracks": tracks,
        "checks": {
            "gate_config": {"status": "PASS" if cfg_ok else "FAIL", "mode": cfg.mode, "error": cfg.config_error},
            "audit_chain": {
                "status": "PASS" if chain_ok else "FAIL",
                "checked": chain.get("checked", 0),
                "trust_model": chain.get("trust_model"),
                "error": chain.get("error"),
            },
            "entry_pause": {"status": "PASS" if ep_ok else "FAIL", "state": ep.get("status"), "active": ep.get("active"), "reason": ep.get("reason")},
            "context_feed": {"status": "PASS" if ctx_ok else "FAIL", "detail": ctx_detail},
            "synthetic_probes": probe_details,
        },
        "notes": ["READ_ONLY_PREFLIGHT_CANARY", "ZERO_ORDERS_ZERO_AUDIT_WRITES"],
    }
    if output_path:
        _atomic_write_json(pathlib.Path(output_path), report)
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Atlas Risk Guard read-only Pre-Flight Canary self-check.")
    parser.add_argument("--data-dir", default="data", help="Data directory (default: data)")
    parser.add_argument("--config", default=None, help="Optional gate JSON config file path")
    parser.add_argument("--entry-pause", default=None, help="Optional entry_pause JSON path")
    parser.add_argument("--standalone-rules-only", action="store_true",
                        help="Evaluate standalone rules-only profile when no --config is given")
    parser.add_argument("--out", default="", help="Persist atomic JSON report to this path")
    args = parser.parse_args(argv)

    default_cfg = GateConfig.standalone_rules_only() if args.standalone_rules_only else GateConfig()
    gate = PreTradeRiskGate(
        data_dir=args.data_dir,
        config=None if args.config else default_cfg,
        config_path=args.config,
        entry_pause_path=args.entry_pause,
    )
    out_p = pathlib.Path(args.out) if args.out else (pathlib.Path(args.data_dir) / "preflight_canary.json")
    rep = run_preflight_canary(gate, output_path=out_p)
    print(json.dumps(rep, ensure_ascii=False, indent=2))
    return 0 if rep["status"] == "PASS" else 2


if __name__ == "__main__":
    sys.exit(main())
