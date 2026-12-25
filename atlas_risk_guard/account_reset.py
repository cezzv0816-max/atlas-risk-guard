#!/usr/bin/env python3
"""Atlas Risk Guard v2.1 — Audited Local CLI to Reset Latched Account Circuit Breakers.

Usage:
    atlas-account-reset --account desk-1 --reason "Post-incident review complete" [--reset-hwm 1000]
"""
from __future__ import annotations

import argparse
import json
import sys

from .gate import PreTradeRiskGate


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audited local CLI to unlock latched Atlas account circuit breakers."
    )
    parser.add_argument("--data-dir", default="data", help="Gate data directory (default: data)")
    parser.add_argument("--config", default=None, help="Optional gate config JSON path")
    parser.add_argument("--account", required=True, help="Account ID to reset")
    parser.add_argument("--reason", required=True, help="Mandatory audit reason for unlocking circuit breakers")
    parser.add_argument("--operator", default="local-cli", help="Operator identity recorded in audit log")
    parser.add_argument("--reset-hwm", type=float, default=None, help="Optional new HWM & day-start equity anchor")
    parser.add_argument("--keep-daily-halt", action="store_true", help="Do not clear daily loss halt")
    parser.add_argument("--keep-drawdown-halt", action="store_true", help="Do not clear drawdown halt")
    parser.add_argument("--keep-cooldown", action="store_true", help="Do not clear consecutive-loss cooldown")
    args = parser.parse_args(argv)

    if args.reset_hwm is not None and args.reset_hwm <= 0:
        print("ERROR: --reset-hwm must be a positive number", file=sys.stderr)
        return 2

    gate = PreTradeRiskGate(data_dir=args.data_dir, config_path=args.config)
    res = gate.reset_account_circuit_breakers(
        args.account,
        reset_hwm_to_equity=args.reset_hwm,
        clear_daily_halt=not args.keep_daily_halt,
        clear_drawdown_halt=not args.keep_drawdown_halt,
        clear_cooldown=not args.keep_cooldown,
        operator=args.operator,
        reason=args.reason,
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("ok") else 2


if __name__ == "__main__":
    sys.exit(main())
