#!/usr/bin/env python3
"""Atlas Risk Guard — Atomic Holiday / Thin-Market Entry Pause Switch.

Zero third-party dependencies (Python 3.10+ stdlib only).
File-backed atomic JSON state (`tempfile + fsync + os.replace`) checked ONLY on brand-new
pre-trade entry evaluations. NEVER blocks exits, reductions, stop-loss protection, or telemetry.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
import os
import pathlib
import sys
import tempfile
from typing import Any

ENTRY_PAUSE_SCHEMA = "atlas_entry_pause_v1"
REASON_ENTRY_PAUSE_ACTIVE = "ENTRY_PAUSE_ACTIVE"
REASON_ENTRY_PAUSE_INVALID = "ENTRY_PAUSE_FILE_INVALID"
MAX_PAUSE_BYTES = 16384


def _aware_utc(value: Any) -> datetime:
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str) and value.strip():
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    else:
        raise ValueError("timezone-aware ISO-8601 timestamp required")
    if dt.tzinfo is None or dt.utcoffset() is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def default_entry_pause_path(data_dir: pathlib.Path | str = "data") -> pathlib.Path:
    env_p = os.environ.get("ATLAS_ENTRY_PAUSE_PATH")
    if env_p:
        return pathlib.Path(env_p)
    return pathlib.Path(data_dir) / "entry_pause.json"


def read_entry_pause(
    path: pathlib.Path | str | None = None,
    *,
    data_dir: pathlib.Path | str = "data",
    now: datetime | None = None,
) -> dict[str, Any]:
    target = pathlib.Path(path) if path is not None else default_entry_pause_path(data_dir)
    now_dt = _aware_utc(now) if now is not None else datetime.now(timezone.utc)
    base: dict[str, Any] = {
        "schema": ENTRY_PAUSE_SCHEMA,
        "path": str(target),
        "active": False,
        "paused_flag": False,
        "expired": False,
        "status": "INACTIVE",
        "reason": None,
        "set_at": None,
        "until": None,
        "remaining_minutes": None,
        "operator": None,
    }
    if not target.exists():
        return base
    try:
        if target.is_symlink() or not target.is_file():
            raise ValueError("entry pause path must be a regular file")
        raw = target.read_bytes()
        if len(raw) > MAX_PAUSE_BYTES:
            raise ValueError("entry pause file exceeds 16KB safety bound")
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict) or data.get("schema") != ENTRY_PAUSE_SCHEMA:
            raise ValueError("entry pause schema mismatch")
        paused_flag = data.get("paused")
        if not isinstance(paused_flag, bool):
            raise ValueError("entry pause boolean `paused` flag required")
        reason = data.get("reason")
        if reason is not None and not isinstance(reason, str):
            reason = str(reason)
        set_at = _aware_utc(data["set_at"]).isoformat() if data.get("set_at") is not None else None
        until_dt = _aware_utc(data["until"]) if data.get("until") is not None else None
        operator = data.get("operator")
        base.update({
            "paused_flag": paused_flag,
            "reason": reason,
            "set_at": set_at,
            "until": until_dt.isoformat() if until_dt else None,
            "operator": str(operator) if operator is not None else None,
        })
        if not paused_flag:
            base["status"] = "INACTIVE"
            return base
        if until_dt is not None and now_dt >= until_dt:
            base.update({"active": False, "expired": True, "status": "EXPIRED", "remaining_minutes": 0})
            return base
        rem = int(max(0, (until_dt - now_dt).total_seconds() // 60)) if until_dt else None
        base.update({"active": True, "status": "ACTIVE", "remaining_minutes": rem})
        return base
    except (OSError, ValueError, TypeError, KeyError) as exc:
        base.update({
            "active": True,
            "paused_flag": True,
            "status": "INVALID_FAIL_CLOSED",
            "reason": f"{REASON_ENTRY_PAUSE_INVALID}:{type(exc).__name__}",
        })
        return base


def write_entry_pause(
    *,
    paused: bool,
    reason: str | None = None,
    until: datetime | str | None = None,
    hours: float | None = None,
    path: pathlib.Path | str | None = None,
    data_dir: pathlib.Path | str = "data",
    operator: str = "cli",
    now: datetime | None = None,
) -> dict[str, Any]:
    target = pathlib.Path(path) if path is not None else default_entry_pause_path(data_dir)
    now_dt = _aware_utc(now) if now is not None else datetime.now(timezone.utc)
    until_iso = None
    if paused:
        if until is not None:
            until_iso = _aware_utc(until).isoformat()
        elif hours is not None:
            h_val = float(hours)
            if h_val <= 0:
                raise ValueError("hours must be positive")
            until_iso = (now_dt + timedelta(hours=h_val)).isoformat()

    clean_reason = reason.strip()[:120] if isinstance(reason, str) and reason.strip() else None
    payload = {
        "schema": ENTRY_PAUSE_SCHEMA,
        "paused": bool(paused),
        "reason": clean_reason or ("Holiday / thin-market pause" if paused else None),
        "set_at": now_dt.isoformat(),
        "until": until_iso,
        "operator": str(operator or "cli")[:48],
    }
    body = json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2).encode("utf-8") + b"\n"
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=".entry-pause-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(body)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, str(target))
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return read_entry_pause(target, now=now_dt)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Manage Atlas Risk Guard holiday / thin-market entry_pause switch.")
    parser.add_argument("--data-dir", default="data", help="Data directory (default: data)")
    parser.add_argument("--path", default=None, help="Explicit state file path override")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_on = sub.add_parser("on", help="Pause brand-new entries (exits & stop protection remain active)")
    p_on.add_argument("--reason", default="Holiday / thin-market pause")
    p_on.add_argument("--until", default=None, help="ISO-8601 UTC auto-resume timestamp")
    p_on.add_argument("--hours", type=float, default=None, help="Auto-resume after N hours")
    p_on.add_argument("--operator", default="cli")

    p_off = sub.add_parser("off", help="Resume brand-new entries")
    p_off.add_argument("--operator", default="cli")

    sub.add_parser("status", help="Print current entry_pause JSON status")

    args = parser.parse_args(argv)
    if args.cmd == "on":
        st = write_entry_pause(
            paused=True, reason=args.reason, until=args.until, hours=args.hours,
            path=args.path, data_dir=args.data_dir, operator=args.operator,
        )
    elif args.cmd == "off":
        st = write_entry_pause(
            paused=False, reason=None, path=args.path, data_dir=args.data_dir, operator=args.operator,
        )
    else:
        st = read_entry_pause(path=args.path, data_dir=args.data_dir)
    print(json.dumps(st, ensure_ascii=False, indent=2))
    return 0 if st.get("status") != "INVALID_FAIL_CLOSED" else 2


if __name__ == "__main__":
    sys.exit(main())
