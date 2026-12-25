#!/usr/bin/env python3
"""CLI verifier for Atlas Pre-Trade Risk Gate SHA-256 / HMAC-SHA256 JSONL audit logs (v2.0)."""
from __future__ import annotations

import argparse
import json
import sys

from .audit import verify_audit_chain


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify Atlas pre_trade_audit.jsonl hash chain (and optional HMAC-SHA256) integrity."
    )
    parser.add_argument("path", nargs="?", default="data/pre_trade_audit.jsonl", help="Path to pre_trade_audit.jsonl")
    parser.add_argument("--allow-truncated-head", action="store_true",
                        help="Allow rotated segment starting at seq > 1 (default requires genesis seq=1)")
    parser.add_argument("--hmac-key", default=None,
                        help="Optional HMAC-SHA256 secret (falls back to ATLAS_AUDIT_HMAC_KEY env var)")
    args = parser.parse_args(argv)
    result = verify_audit_chain(args.path, allow_truncated_head=args.allow_truncated_head, hmac_key=args.hmac_key)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
