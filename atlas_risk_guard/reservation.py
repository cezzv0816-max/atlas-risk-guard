"""Pre-Trade In-Flight Order Reservation Ledger (eliminates concurrent TOCTOU exposure bypasses).

How it works:
  - Every `ALLOW` decision reserves slots, sector capacity, and gross notional for `ttl_seconds`
    inside the gate's serialized evaluation lock (thread lock + timed cross-process file lock).
  - Subsequent concurrent evaluations see `open_positions + active_reservations` immediately,
    preventing N simultaneous orders from exceeding `max_open_positions`, `max_sector_positions`,
    or `max_total_leverage` against a stale position snapshot.
  - Supports `client_order_id` idempotency: retrying the exact same order returns the active
    reservation without double-counting; reusing a `client_order_id` with different parameters
    fails closed (`DUPLICATE_CLIENT_ORDER_ID_CONFLICT`).
  - Call `confirm(reservation_id)` when filled (once visible in broker positions) or
    `release(reservation_id)` on exchange rejection/cancellation. Unreleased reservations
    auto-expire after `ttl_seconds`.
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


def _atomic_write_json(path: pathlib.Path, payload: dict[str, Any], *, fsync: bool = False) -> None:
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

    def __init__(self, state_path: pathlib.Path | None = None, *, persist: bool = True, fsync: bool = False):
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
    def _prune_expired(rows: list[dict[str, Any]], now: datetime) -> list[dict[str, Any]]:
        active: list[dict[str, Any]] = []
        for r in rows:
            exp = parse_iso_utc(r.get("expires_at"))
            if exp is not None and exp > now:
                active.append(r)
        return active

    def active_for_account(self, account_id: str, now: datetime) -> list[dict[str, Any]]:
        rows = self._prune_expired(self._load(), now)
        return [r for r in rows if r.get("account_id") == account_id]

    def list_all_active(self, now: datetime, *, account_id: str | None = None) -> list[dict[str, Any]]:
        rows = self._prune_expired(self._load(), now)
        if account_id:
            return [r for r in rows if r.get("account_id") == account_id]
        return rows

    def check_idempotency(
        self,
        *,
        account_id: str,
        client_order_id: str | None,
        instrument_key: str,
        side: str,
        notional_base: float | None,
        now: datetime,
    ) -> tuple[str, dict[str, Any] | None]:
        """Check whether `client_order_id` matches an active reservation.

        Returns:
          - `("NONE", None)` if no active reservation shares `client_order_id`
          - `("IDEMPOTENT_HIT", reservation)` if identical order intent is already reserved
          - `("CONFLICT", reservation)` if reused with mismatched instrument/side/notional
        """
        if not client_order_id:
            return "NONE", None
        for r in self.active_for_account(account_id, now):
            if r.get("client_order_id") != client_order_id:
                continue
            same_inst = r.get("instrument_key") == instrument_key
            same_side = r.get("side") == side
            prev_not = float(r.get("notional_base") or 0.0)
            same_not = notional_base is not None and abs(prev_not - notional_base) <= max(1e-6, prev_not * 1e-6)
            if same_inst and same_side and same_not:
                return "IDEMPOTENT_HIT", r
            return "CONFLICT", r
        return "NONE", None

    def reserve(
        self,
        *,
        account_id: str,
        strategy_id: str,
        client_order_id: str | None,
        instrument_key: str,
        symbol: str,
        sector: str,
        side: str,
        notional_base: float,
        ttl_seconds: float,
        now: datetime,
    ) -> dict[str, Any]:
        rows = self._prune_expired(self._load(), now)
        resv_id = "rsv_" + secrets.token_hex(8)
        rec = {
            "reservation_id": resv_id,
            "client_order_id": client_order_id,
            "account_id": account_id,
            "strategy_id": strategy_id,
            "instrument_key": instrument_key,
            "symbol": symbol,
            "sector": sector,
            "side": side,
            "notional_base": round(float(notional_base), 6),
            "created_at": now.isoformat(),
            "expires_at": (now + timedelta(seconds=max(0.1, float(ttl_seconds)))).isoformat(),
        }
        rows.append(rec)
        self._save(rows, now)
        return rec

    def release(
        self,
        identifier: str,
        *,
        account_id: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        """Release/confirm an active reservation by `reservation_id` or `client_order_id`."""
        now_dt = now or datetime.now(timezone.utc)
        rows = self._prune_expired(self._load(), now_dt)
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
