"""Pre-Trade In-Flight Order Reservation Ledger (v2.2 — ENTRY & REDUCE_ONLY reservations + non-expiring confirms).

State machine:
  1. `ALLOW` (entry) -> creates `kind="ENTRY"`, `state="ACTIVE"` reservation holding slots/sector/notional
     for `ttl_seconds` (`>= context_max_age_seconds` when live context is enabled).
  2. `ALLOW` (verified `reduce_only=True`) -> creates `kind="REDUCE_ONLY"`, `state="ACTIVE"` reservation
     holding both `quantity` and `notional_base` so sequential/concurrent exit orders can never over-close
     and flip a position into an unprotected reverse exposure before the broker snapshot updates.
  3. `confirm()` -> transitions `ACTIVE` -> `FILLED_PENDING_SNAPSHOT` with `confirmed_at = now`.
     By default (`expire_confirmed_on_ttl=False`), confirmed fills NEVER silently vanish on TTL expiry:
     they settle ONLY when an authoritative broker snapshot catches up (`status.captured_at >= confirmed_at`)
     or an operator explicitly calls `release()`. If `now > expires_at` before a fresh snapshot arrives,
     `snapshot_overdue` is flagged `True` (surfaced in `/health` and Prometheus `/metrics`).
  4. `client_order_id` idempotency verifies a canonical SHA-256 `request_fingerprint` across ALL risk-relevant
     fields (`account_id`, `strategy_id`, `instrument_key`, `side`, `reduce_only`, `entry_price`, `stop_price`,
     `quantity`, `notional_base`, `ccy`, `quote_ccy`, `fx_rate`, `contract_multiplier`, filters, `config_sha256`).
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
import pathlib
import secrets
import tempfile
from typing import Any

from .models import parse_iso_utc

RESERVATIONS_SCHEMA = "atlas_inflight_reservations_v2"


def _atomic_write_json(path: pathlib.Path, payload: dict[str, Any], *, fsync: bool = True) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".resv-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(body)
            fh.flush()
            if fsync:
                os.fsync(fh.fileno())
        os.replace(tmp_name, str(path))
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


class ReservationLedger:
    """Thread- and cross-process-safe in-flight reservation store (caller holds evaluation lock)."""

    def __init__(self, state_path: pathlib.Path | None = None, *, persist: bool = True, fsync: bool = True):
        self.state_path = state_path
        self.persist = bool(persist and state_path is not None)
        self.fsync = bool(fsync)
        self._mem_records: list[dict[str, Any]] = []

    def _load(self) -> list[dict[str, Any]]:
        if not self.persist or self.state_path is None:
            return list(self._mem_records)
        if not self.state_path.exists():
            return []
        raw = json.loads(self.state_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or raw.get("schema") != RESERVATIONS_SCHEMA:
            raise ValueError("Corrupted inflight_reservations.json schema")
        rows = raw.get("reservations")
        if not isinstance(rows, list):
            raise ValueError("Corrupted inflight_reservations.json rows")
        return [r for r in rows if isinstance(r, dict)]

    def _save(self, rows: list[dict[str, Any]], now: datetime) -> None:
        self._mem_records = list(rows)
        if self.persist and self.state_path is not None:
            _atomic_write_json(
                self.state_path,
                {
                    "schema": RESERVATIONS_SCHEMA,
                    "updated_at": now.isoformat(),
                    "reservations": rows,
                },
                fsync=self.fsync,
            )

    @staticmethod
    def _prune_active(
        rows: list[dict[str, Any]],
        now: datetime,
        *,
        status_captured_at: datetime | None = None,
        expire_confirmed_on_ttl: bool = False,
    ) -> tuple[list[dict[str, Any]], bool]:
        active: list[dict[str, Any]] = []
        changed = False
        for r in rows:
            exp = parse_iso_utc(r.get("expires_at"))
            state = str(r.get("state") or "ACTIVE")
            if state == "FILLED_PENDING_SNAPSHOT":
                conf_dt = parse_iso_utc(r.get("confirmed_at"))
                if status_captured_at is not None and conf_dt is not None and status_captured_at >= conf_dt:
                    # Authoritative broker snapshot caught up past fill time -> settle cleanly!
                    changed = True
                    continue
                if exp is not None and exp <= now:
                    if expire_confirmed_on_ttl:
                        changed = True
                        continue
                    # Default Fail-Closed: NEVER silently drop a confirmed fill on TTL timeout; flag overdue alert!
                    if not r.get("snapshot_overdue"):
                        r = dict(r)
                        r["snapshot_overdue"] = True
                        changed = True
                active.append(r)
                continue

            # Unconfirmed ACTIVE reservations expire normally on TTL
            if exp is None or exp <= now:
                changed = True
                continue
            active.append(r)
        return active, changed

    def active_for_account(
        self,
        account_id: str,
        now: datetime,
        *,
        status_captured_at: datetime | None = None,
        expire_confirmed_on_ttl: bool = False,
        persist_pruned: bool = True,
    ) -> list[dict[str, Any]]:
        rows, changed = self._prune_active(
            self._load(),
            now,
            status_captured_at=status_captured_at,
            expire_confirmed_on_ttl=expire_confirmed_on_ttl,
        )
        if changed and persist_pruned:
            self._save(rows, now)
        return [r for r in rows if r.get("account_id") == account_id]

    def list_all_active(
        self,
        now: datetime,
        *,
        account_id: str | None = None,
        status_captured_at: datetime | None = None,
        expire_confirmed_on_ttl: bool = False,
    ) -> list[dict[str, Any]]:
        rows, _ = self._prune_active(
            self._load(),
            now,
            status_captured_at=status_captured_at,
            expire_confirmed_on_ttl=expire_confirmed_on_ttl,
        )
        if account_id:
            return [r for r in rows if r.get("account_id") == account_id]
        return rows

    def overdue_confirmed_count(self, now: datetime) -> int:
        rows = self.list_all_active(now, expire_confirmed_on_ttl=False)
        return sum(1 for r in rows if r.get("state") == "FILLED_PENDING_SNAPSHOT" and r.get("snapshot_overdue"))

    def check_idempotency(
        self,
        *,
        account_id: str,
        client_order_id: str | None,
        request_fingerprint: str,
        now: datetime,
        status_captured_at: datetime | None = None,
        expire_confirmed_on_ttl: bool = False,
    ) -> tuple[str, dict[str, Any] | None]:
        """Check whether `client_order_id` matches an active/pending reservation with identical fingerprint."""
        if not client_order_id:
            return "NONE", None
        for r in self.active_for_account(
            account_id,
            now,
            status_captured_at=status_captured_at,
            expire_confirmed_on_ttl=expire_confirmed_on_ttl,
            persist_pruned=False,
        ):
            if r.get("client_order_id") != client_order_id:
                continue
            prev_fp = str(r.get("request_fingerprint") or "")
            if prev_fp and prev_fp == request_fingerprint:
                return "IDEMPOTENT_HIT", r
            return "CONFLICT", r
        return "NONE", None

    def reserve(
        self,
        *,
        account_id: str,
        strategy_id: str,
        client_order_id: str | None,
        request_fingerprint: str,
        instrument_key: str,
        symbol: str,
        sector: str,
        side: str,
        notional_base: float,
        ttl_seconds: float,
        now: datetime,
        kind: str = "ENTRY",
        quantity: float | None = None,
        expire_confirmed_on_ttl: bool = False,
    ) -> dict[str, Any]:
        rows, _ = self._prune_active(self._load(), now, expire_confirmed_on_ttl=expire_confirmed_on_ttl)
        resv_id = "rsv_" + secrets.token_hex(8)
        rec = {
            "reservation_id": resv_id,
            "kind": "REDUCE_ONLY" if kind == "REDUCE_ONLY" else "ENTRY",
            "state": "ACTIVE",
            "client_order_id": client_order_id,
            "request_fingerprint": request_fingerprint,
            "account_id": account_id,
            "strategy_id": strategy_id,
            "instrument_key": instrument_key,
            "symbol": symbol,
            "sector": sector,
            "side": side,
            "notional_base": round(float(notional_base), 6),
            "quantity": round(abs(float(quantity)), 8) if (quantity is not None and quantity > 0) else None,
            "created_at": now.isoformat(),
            "confirmed_at": None,
            "snapshot_overdue": False,
            "expires_at": (now + timedelta(seconds=max(0.1, float(ttl_seconds)))).isoformat(),
        }
        rows.append(rec)
        self._save(rows, now)
        return rec

    def confirm(
        self,
        identifier: str,
        *,
        account_id: str | None = None,
        min_hold_seconds: float = 120.0,
        expire_confirmed_on_ttl: bool = False,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        """Mark an active reservation as `FILLED_PENDING_SNAPSHOT`.

        Holds quota until an authoritative broker snapshot with `captured_at >= confirmed_at`
        arrives (or an operator explicitly calls `release()`).
        """
        now_dt = now or datetime.now(timezone.utc)
        rows, _ = self._prune_active(self._load(), now_dt, expire_confirmed_on_ttl=expire_confirmed_on_ttl)
        matched: dict[str, Any] | None = None
        for r in rows:
            matches_id = r.get("reservation_id") == identifier or (
                r.get("client_order_id") is not None and r.get("client_order_id") == identifier
            )
            matches_acct = account_id is None or r.get("account_id") == account_id
            if matched is None and matches_id and matches_acct:
                r["state"] = "FILLED_PENDING_SNAPSHOT"
                r["confirmed_at"] = now_dt.isoformat()
                r["snapshot_overdue"] = False
                cur_exp = parse_iso_utc(r.get("expires_at"))
                hold_exp = now_dt + timedelta(seconds=max(0.1, float(min_hold_seconds)))
                if cur_exp is None or hold_exp > cur_exp:
                    r["expires_at"] = hold_exp.isoformat()
                matched = dict(r)
                break
        if matched is not None:
            self._save(rows, now_dt)
        return matched

    def release(
        self,
        identifier: str,
        *,
        account_id: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        """Immediately release a reservation by `reservation_id` or `client_order_id` (cancel/reject/operator)."""
        now_dt = now or datetime.now(timezone.utc)
        rows, _ = self._prune_active(self._load(), now_dt, expire_confirmed_on_ttl=False)
        removed: dict[str, Any] | None = None
        kept: list[dict[str, Any]] = []
        for r in rows:
            matches_id = r.get("reservation_id") == identifier or (
                r.get("client_order_id") is not None and r.get("client_order_id") == identifier
            )
            matches_acct = account_id is None or r.get("account_id") == account_id
            if removed is None and matches_id and matches_acct:
                removed = r
            else:
                kept.append(r)
        if removed is not None:
            self._save(kept, now_dt)
        return removed
