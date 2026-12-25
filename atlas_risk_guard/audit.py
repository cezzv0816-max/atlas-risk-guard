"""Append-only (`O_APPEND` + `fsync`) timed cross-process locked SHA-256 / HMAC-SHA256 audit log (v2.0)."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import pathlib
from typing import Any

from .locking import timed_file_lock
from .models import canonical_sha256

GENESIS_HASH = "0" * 64


def resolve_hmac_key(hmac_key: str | bytes | None) -> bytes | None:
    if hmac_key is None:
        env_key = os.environ.get("ATLAS_AUDIT_HMAC_KEY")
        return env_key.encode("utf-8") if env_key else None
    if isinstance(hmac_key, bytes):
        return hmac_key if hmac_key else None
    s = str(hmac_key)
    return s.encode("utf-8") if s else None


def compute_hmac_hex(key_bytes: bytes, entry_hash: str) -> str:
    return hmac.new(key_bytes, entry_hash.encode("ascii"), hashlib.sha256).hexdigest()


def read_audit_tail(audit_path: pathlib.Path) -> tuple[int, str, str | None]:
    """Read only the last non-empty JSONL record (O(1) memory, multi-process safe)."""
    if not audit_path.exists():
        return 0, GENESIS_HASH, None
    size = audit_path.stat().st_size
    if size == 0:
        return 0, GENESIS_HASH, None
    with audit_path.open("rb") as fh:
        chunk_size = min(size, 65536)
        while True:
            offset = max(0, size - chunk_size)
            fh.seek(offset)
            data = fh.read(chunk_size)
            lines = [ln for ln in data.splitlines() if ln.strip()]
            if offset > 0 and len(lines) < 2 and chunk_size < size:
                chunk_size = min(size, chunk_size * 2)
                continue
            if not lines:
                return 0, GENESIS_HASH, None
            last = json.loads(lines[-1].decode("utf-8"))
            audit = last.get("audit") or {}
            seq = audit.get("seq")
            entry_hash = audit.get("entry_sha256")
            if not isinstance(seq, int) or seq < 1 or not isinstance(entry_hash, str) or len(entry_hash) != 64:
                raise ValueError("Corrupted audit tail metadata")
            return seq, entry_hash, last.get("checked_at")


def append_audit_record(
    audit_path: pathlib.Path,
    lock_path: pathlib.Path,
    receipt: dict[str, Any],
    *,
    hmac_key: bytes | None = None,
    fsync: bool = True,
    lock_timeout_s: float = 10.0,
) -> tuple[int, str]:
    """Sign and durably append one receipt under a timed cross-process lock."""
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    with timed_file_lock(lock_path, timeout_s=lock_timeout_s):
        tail_seq, tail_hash, _ = read_audit_tail(audit_path)
        next_seq = tail_seq + 1
        receipt["audit"] = {"seq": next_seq, "prev_sha256": tail_hash}
        entry_hash = canonical_sha256(receipt)
        receipt["audit"]["entry_sha256"] = entry_hash
        if hmac_key is not None:
            receipt["audit"]["hmac_sha256"] = compute_hmac_hex(hmac_key, entry_hash)

        line_bytes = (json.dumps(receipt, ensure_ascii=False) + "\n").encode("utf-8")
        with audit_path.open("ab") as af:
            af.write(line_bytes)
            af.flush()
            if fsync:
                os.fsync(af.fileno())
        return next_seq, entry_hash


def verify_audit_chain(
    audit_path: pathlib.Path | str,
    *,
    allow_truncated_head: bool = False,
    hmac_key: str | bytes | None = None,
) -> dict[str, Any]:
    """Verify monotonic seq, genesis head, SHA-256 chain, and optional HMAC-SHA256 signatures.

    Threat model:
      - `LOCAL_HASH_CHAIN_ONLY`: detects accidental edits, corruption, and head truncation (`first_seq != 1`).
      - `HMAC_SHA256_AUTHENTICATED`: requires secret key to forge or rewrite records; pair with
        off-host shipping or external anchoring of `(last_seq, head_sha256)` to detect tail truncation.
    """
    p = pathlib.Path(audit_path)
    key_bytes = resolve_hmac_key(hmac_key)
    base_res = {
        "ok": True,
        "checked": 0,
        "first_seq": None,
        "last_seq": None,
        "head_sha256": None,
        "hmac_verified": False,
        "hmac_signed_records": 0,
        "trust_model": "HMAC_SHA256_AUTHENTICATED" if key_bytes else "LOCAL_HASH_CHAIN_ONLY",
        "error": None,
    }
    if not p.exists():
        return base_res
    try:
        lines = [ln for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]
    except OSError as exc:
        return {**base_res, "ok": False, "error": f"READ_ERROR: {exc}"}

    prev_hash = None
    prev_seq = None
    first_seq = None
    checked = 0
    hmac_signed = 0
    for idx, raw in enumerate(lines, 1):
        try:
            rec = json.loads(raw)
        except ValueError as exc:
            return {**base_res, "ok": False, "checked": checked, "first_seq": first_seq, "last_seq": prev_seq,
                    "head_sha256": prev_hash, "error": f"LINE_{idx}_INVALID_JSON: {exc}"}
        audit = rec.get("audit")
        if not isinstance(audit, dict):
            return {**base_res, "ok": False, "checked": checked, "first_seq": first_seq, "last_seq": prev_seq,
                    "head_sha256": prev_hash, "error": f"LINE_{idx}_MISSING_AUDIT_BLOCK"}
        seq = audit.get("seq")
        claimed_prev = audit.get("prev_sha256")
        claimed_hash = audit.get("entry_sha256")
        claimed_hmac = audit.get("hmac_sha256")
        if not isinstance(seq, int) or seq < 1 or not isinstance(claimed_hash, str):
            return {**base_res, "ok": False, "checked": checked, "first_seq": first_seq, "last_seq": prev_seq,
                    "head_sha256": prev_hash, "error": f"LINE_{idx}_MALFORMED_AUDIT_FIELDS"}
        if first_seq is None:
            first_seq = seq
            if seq != 1 and not allow_truncated_head:
                return {**base_res, "ok": False, "checked": checked, "first_seq": first_seq, "last_seq": prev_seq,
                        "head_sha256": prev_hash,
                        "error": f"LINE_{idx}_HEAD_TRUNCATED_NOT_GENESIS (first_seq={seq})"}
            if seq == 1 and claimed_prev != GENESIS_HASH:
                return {**base_res, "ok": False, "checked": checked, "first_seq": first_seq, "last_seq": prev_seq,
                        "head_sha256": prev_hash, "error": f"LINE_{idx}_GENESIS_HASH_MISMATCH"}
        else:
            if seq != prev_seq + 1:
                return {**base_res, "ok": False, "checked": checked, "first_seq": first_seq, "last_seq": prev_seq,
                        "head_sha256": prev_hash, "error": f"LINE_{idx}_SEQ_GAP: expected {prev_seq + 1}, got {seq}"}
            if claimed_prev != prev_hash:
                return {**base_res, "ok": False, "checked": checked, "first_seq": first_seq, "last_seq": prev_seq,
                        "head_sha256": prev_hash, "error": f"LINE_{idx}_PREV_HASH_MISMATCH"}

        body = dict(rec)
        body["audit"] = {"seq": seq, "prev_sha256": claimed_prev}
        actual_hash = canonical_sha256(body)
        if actual_hash != claimed_hash:
            return {**base_res, "ok": False, "checked": checked, "first_seq": first_seq, "last_seq": prev_seq,
                    "head_sha256": prev_hash, "error": f"LINE_{idx}_HASH_TAMPERED (seq={seq})"}

        if key_bytes is not None:
            if not isinstance(claimed_hmac, str) or not hmac.compare_digest(
                compute_hmac_hex(key_bytes, actual_hash), claimed_hmac
            ):
                return {**base_res, "ok": False, "checked": checked, "first_seq": first_seq, "last_seq": prev_seq,
                        "head_sha256": prev_hash, "error": f"LINE_{idx}_HMAC_INVALID (seq={seq})"}
            hmac_signed += 1
        elif isinstance(claimed_hmac, str):
            hmac_signed += 1

        prev_hash = claimed_hash
        prev_seq = seq
        checked += 1

    return {
        "ok": True,
        "checked": checked,
        "first_seq": first_seq,
        "last_seq": prev_seq,
        "head_sha256": prev_hash,
        "hmac_verified": bool(key_bytes is not None and checked > 0),
        "hmac_signed_records": hmac_signed,
        "trust_model": "HMAC_SHA256_AUTHENTICATED" if (key_bytes is not None and checked > 0) else "LOCAL_HASH_CHAIN_ONLY",
        "error": None,
    }
