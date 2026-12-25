"""Account-level circuit breakers & sliding-window order rate limiter (v2.1).

Security & lifecycle guarantees:
  - **Gateway-computed daily loss**: tracks `day_start_equity` per configurable trading day
    (`trading_day_utc_offset_hours` + `trading_day_rollover_hour`) and computes equity-based
    daily loss independently of self-reported `pnl_pct`.
  - **Explicit latched halts (anti-self-unlock)**:
      - Once `daily_loss_halted` triggers, it stays latched for the rest of the trading day
        (resets cleanly on the next trading day or via explicit operator reset).
      - Once `drawdown_halted` triggers, it stays explicitly latched EVEN IF equity later
        recovers, until an operator executes `reset_circuit_breaker()` / `atlas-account-reset`
        (which appends an auditable `OPERATOR_ACCOUNT_RESET` entry to the hash chain).
      - Positive `pnl_pct > 0` in `record_trade_outcome()` can NEVER un-latch an active halt
        or cancel an active consecutive-loss cooldown.
  - **Automatic timed cooldown recovery**: once `now >= cooldown_until`, the expired cooldown
    and loss streak automatically clear so trading resumes cleanly without permanent lockup.
  - **Durable persistence**: atomic write + `fsync=True` by default.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
import pathlib
import tempfile
from typing import Any

from .models import parse_iso_utc, to_finite_float

ACCOUNT_STATE_SCHEMA = "atlas_account_risk_state_v2"
_EPS = 1e-9


def trading_day_key(
    now: datetime,
    *,
    utc_offset_hours: float = 0.0,
    rollover_hour: int = 0,
) -> str:
    """Compute trading-day date key (`YYYY-MM-DD`) in operator timezone with configurable rollover hour.

    Examples:
      - UTC midnight default: `utc_offset_hours=0.0, rollover_hour=0`
      - US Eastern midnight:  `utc_offset_hours=-5.0, rollover_hour=0`
      - China futures night session (rolls at 21:00 CST): `utc_offset_hours=8.0, rollover_hour=21`
    """
    shifted = now.astimezone(timezone.utc) + timedelta(hours=float(utc_offset_hours)) - timedelta(hours=int(rollover_hour))
    return shifted.date().isoformat()


def _atomic_write_json(path: pathlib.Path, payload: dict[str, Any], *, fsync: bool = True) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".acct-risk-", suffix=".tmp")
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


class AccountRiskStateStore:
    """Tracks per-account daily PnL, HWM drawdown latches, consecutive-loss cooldowns & 60s order rate."""

    def __init__(self, state_path: pathlib.Path | None = None, *, persist: bool = True, fsync: bool = True):
        self.state_path = state_path
        self.persist = bool(persist and state_path is not None)
        self.fsync = bool(fsync)
        self._mem_state: dict[str, Any] = {"schema": ACCOUNT_STATE_SCHEMA, "accounts": {}, "order_rates": {}}

    def _load(self) -> dict[str, Any]:
        if not self.persist or self.state_path is None:
            return json.loads(json.dumps(self._mem_state))
        if not self.state_path.exists():
            return {"schema": ACCOUNT_STATE_SCHEMA, "accounts": {}, "order_rates": {}}
        raw = json.loads(self.state_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or raw.get("schema") != ACCOUNT_STATE_SCHEMA:
            raise ValueError("Corrupted account_risk_state.json schema")
        raw.setdefault("accounts", {})
        raw.setdefault("order_rates", {})
        return raw

    def _save(self, state: dict[str, Any], now: datetime) -> None:
        state["updated_at"] = now.isoformat()
        self._mem_state = json.loads(json.dumps(state))
        if self.persist and self.state_path is not None:
            _atomic_write_json(self.state_path, state, fsync=self.fsync)

    @staticmethod
    def _rollover_and_expire_cooldown(
        acct: dict[str, Any],
        today: str,
        now: datetime,
        equity_base: float | None,
    ) -> bool:
        changed = False
        prev_day = acct.get("trading_day") or acct.get("utc_date")
        if prev_day != today:
            acct["trading_day"] = today
            acct["utc_date"] = today
            acct["daily_pnl_pct"] = 0.0
            acct["daily_loss_halted"] = False
            acct["day_start_equity"] = round(equity_base, 6) if (equity_base is not None and equity_base > 0) else None
            changed = True
        elif acct.get("day_start_equity") is None and equity_base is not None and equity_base > 0:
            acct["day_start_equity"] = round(equity_base, 6)
            changed = True

        # Auto-recover timed consecutive-loss cooldown once `now >= cooldown_until`!
        cd_raw = acct.get("cooldown_until")
        if cd_raw:
            cd_dt = parse_iso_utc(cd_raw)
            if cd_dt is None or now >= cd_dt:
                acct["cooldown_until"] = None
                acct["consecutive_losses"] = 0
                changed = True
        return changed

    def snapshot_for(
        self,
        account_id: str,
        strategy_id: str,
        *,
        equity_base: float | None,
        status: dict[str, Any],
        now: datetime,
        max_daily_loss_pct: float = 0.0,
        max_drawdown_pct: float = 0.0,
        utc_offset_hours: float = 0.0,
        rollover_hour: int = 0,
        persist_updates: bool = True,
    ) -> tuple[dict[str, Any], int]:
        """Build effective account-risk snapshot, apply latches & auto-recover expired cooldowns."""
        state = self._load()
        today = trading_day_key(now, utc_offset_hours=utc_offset_hours, rollover_hour=rollover_hour)
        accts = state.setdefault("accounts", {})
        existed = account_id in accts
        acct = dict(accts.get(account_id) or {})

        changed = self._rollover_and_expire_cooldown(acct, today, now, equity_base)

        local_daily_pnl = float(acct.get("daily_pnl_pct") or 0.0)
        day_start_eq = to_finite_float(acct.get("day_start_equity"))
        eq_daily_loss = 0.0
        if day_start_eq is not None and day_start_eq > 0 and equity_base is not None and equity_base > 0:
            eq_daily_loss = max(0.0, (day_start_eq - equity_base) / day_start_eq * 100.0)

        hwm = to_finite_float(acct.get("high_water_mark_equity"))
        drawdown_halted = bool(acct.get("drawdown_halted", False))
        computed_dd = 0.0
        if equity_base is not None and equity_base > 0:
            if hwm is None or (equity_base > hwm and not drawdown_halted):
                hwm = equity_base
                acct["high_water_mark_equity"] = round(hwm, 6)
                changed = True
            if hwm is not None and hwm > 0:
                computed_dd = max(0.0, (hwm - equity_base) / hwm * 100.0)
                if abs(float(acct.get("current_drawdown_pct") or 0.0) - computed_dd) > 1e-6:
                    acct["current_drawdown_pct"] = round(computed_dd, 4)
                    changed = True

        # Merge optional authoritative status.account_risk (stricter wins)
        ext = status.get("account_risk") if isinstance(status.get("account_risk"), dict) else {}
        ext_daily_pnl = to_finite_float(ext.get("daily_pnl_pct"))
        ext_daily_loss = max(0.0, -ext_daily_pnl) if ext_daily_pnl is not None else 0.0
        eff_daily_loss = max(eq_daily_loss, max(0.0, -local_daily_pnl), ext_daily_loss)
        eff_daily_pnl = min(local_daily_pnl, -eq_daily_loss, ext_daily_pnl) if ext_daily_pnl is not None else min(local_daily_pnl, -eq_daily_loss)

        ext_dd = to_finite_float(ext.get("drawdown_pct"))
        eff_dd = max(computed_dd, abs(ext_dd)) if ext_dd is not None else computed_dd

        local_consec = int(acct.get("consecutive_losses") or 0)
        ext_consec = ext.get("consecutive_losses")
        eff_consec = max(local_consec, int(ext_consec)) if isinstance(ext_consec, int) else local_consec

        # Explicit latches: once tripped, persist immediately so subsequent requests / fake PnL cannot un-latch!
        daily_loss_halted = bool(acct.get("daily_loss_halted", False))
        if max_daily_loss_pct > 0 and eff_daily_loss >= max_daily_loss_pct - _EPS and not daily_loss_halted:
            daily_loss_halted = True
            acct["daily_loss_halted"] = True
            acct["daily_loss_halted_at"] = now.isoformat()
            changed = True

        if max_drawdown_pct > 0 and eff_dd >= max_drawdown_pct - _EPS and not drawdown_halted:
            drawdown_halted = True
            acct["drawdown_halted"] = True
            acct["drawdown_halted_at"] = now.isoformat()
            changed = True

        consecutive_loss_halted = bool(acct.get("consecutive_loss_halted", False))
        cooldown_until = acct.get("cooldown_until")
        cooldown_dt = parse_iso_utc(cooldown_until)
        cooldown_active = cooldown_dt is not None and cooldown_dt > now

        if changed and persist_updates and (existed or equity_base is not None or daily_loss_halted or drawdown_halted):
            accts[account_id] = acct
            self._save(state, now)

        # Sliding 60-second order rates per (account_id, strategy_id): separate buckets for entry vs reduce_only
        rate_key = f"{account_id}:{strategy_id}"
        reduce_rate_key = f"{account_id}:{strategy_id}:reduce_only"
        cutoff_ts = now.timestamp() - 60.0
        recent = [
            float(ts)
            for ts in ((state.get("order_rates") or {}).get(rate_key) or [])
            if isinstance(ts, (int, float)) and float(ts) >= cutoff_ts
        ]
        recent_reduce = [
            float(ts)
            for ts in ((state.get("order_rates") or {}).get(reduce_rate_key) or [])
            if isinstance(ts, (int, float)) and float(ts) >= cutoff_ts
        ]

        snap = {
            "trading_day": today,
            "utc_date": today,
            "day_start_equity": round(day_start_eq, 4) if day_start_eq is not None else None,
            "daily_pnl_pct": round(eff_daily_pnl, 4),
            "daily_loss_pct": round(eff_daily_loss, 4),
            "daily_loss_halted": daily_loss_halted,
            "high_water_mark_equity": round(hwm, 4) if hwm is not None else None,
            "drawdown_pct": round(eff_dd, 4),
            "drawdown_halted": drawdown_halted,
            "drawdown_halted_at": acct.get("drawdown_halted_at") if drawdown_halted else None,
            "consecutive_losses": eff_consec,
            "consecutive_loss_halted": consecutive_loss_halted,
            "cooldown_active": cooldown_active,
            "cooldown_until": cooldown_until if cooldown_active else None,
            "recent_reduce_orders_1m": len(recent_reduce),
        }
        return snap, len(recent)

    def record_order_attempt(
        self,
        account_id: str,
        strategy_id: str,
        *,
        equity_base: float | None,
        utc_offset_hours: float = 0.0,
        rollover_hour: int = 0,
        reduce_only: bool = False,
        now: datetime,
    ) -> None:
        """Record an allowed order timestamp into the 60s sliding window & update HWM equity."""
        state = self._load()
        rate_key = f"{account_id}:{strategy_id}:reduce_only" if reduce_only else f"{account_id}:{strategy_id}"
        cutoff_ts = now.timestamp() - 60.0
        rates = state.setdefault("order_rates", {})
        recent = [
            float(ts) for ts in (rates.get(rate_key) or [])
            if isinstance(ts, (int, float)) and float(ts) >= cutoff_ts
        ]
        recent.append(now.timestamp())
        rates[rate_key] = recent[-500:]

        if equity_base is not None and equity_base > 0:
            today = trading_day_key(now, utc_offset_hours=utc_offset_hours, rollover_hour=rollover_hour)
            accts = state.setdefault("accounts", {})
            acct = accts.setdefault(account_id, {})
            self._rollover_and_expire_cooldown(acct, today, now, equity_base)
            hwm = to_finite_float(acct.get("high_water_mark_equity"))
            if hwm is None or (equity_base > hwm and not acct.get("drawdown_halted")):
                acct["high_water_mark_equity"] = round(equity_base, 6)
                acct["current_drawdown_pct"] = 0.0
            elif hwm > 0:
                acct["current_drawdown_pct"] = round(max(0.0, (hwm - equity_base) / hwm * 100.0), 4)

        self._save(state, now)

    def record_trade_outcome(
        self,
        account_id: str,
        *,
        pnl_pct: float,
        equity: float | None = None,
        max_daily_loss_pct: float = 3.0,
        max_drawdown_pct: float = 10.0,
        max_consecutive_losses: int = 5,
        cooldown_minutes: float = 60.0,
        utc_offset_hours: float = 0.0,
        rollover_hour: int = 0,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Record a closed trade's realized PnL % (operator/OMS role only).

        Anti-self-unlock invariant:
          - Positive `pnl_pct` can NEVER clear an active `daily_loss_halted`, `drawdown_halted`,
            `consecutive_loss_halted`, or active `cooldown_until`.
        """
        now_dt = now.astimezone(timezone.utc) if isinstance(now, datetime) else datetime.now(timezone.utc)
        today = trading_day_key(now_dt, utc_offset_hours=utc_offset_hours, rollover_hour=rollover_hour)
        state = self._load()
        accts = state.setdefault("accounts", {})
        acct = accts.setdefault(account_id, {})

        self._rollover_and_expire_cooldown(acct, today, now_dt, equity)

        cd_dt = parse_iso_utc(acct.get("cooldown_until"))
        cooldown_active = cd_dt is not None and cd_dt > now_dt

        p_val = float(pnl_pct)
        if p_val < 0:
            acct["daily_pnl_pct"] = round(float(acct.get("daily_pnl_pct") or 0.0) + p_val, 6)
            streak = int(acct.get("consecutive_losses") or 0) + 1
            acct["consecutive_losses"] = streak
            if max_consecutive_losses > 0 and streak >= max_consecutive_losses:
                if cooldown_minutes > 0:
                    new_cd = now_dt + timedelta(minutes=cooldown_minutes)
                    if cd_dt is None or new_cd > cd_dt:
                        acct["cooldown_until"] = new_cd.isoformat()
                else:
                    acct["consecutive_loss_halted"] = True
        elif p_val > 0:
            # Never erase a latched daily halt or active cooldown/halt via positive PnL!
            if not acct.get("daily_loss_halted"):
                acct["daily_pnl_pct"] = round(float(acct.get("daily_pnl_pct") or 0.0) + p_val, 6)
            if not cooldown_active and not acct.get("consecutive_loss_halted"):
                acct["consecutive_losses"] = 0

        # Evaluate equity & daily/drawdown latches immediately
        day_start_eq = to_finite_float(acct.get("day_start_equity"))
        eq_daily_loss = 0.0
        if equity is not None and equity > 0:
            if day_start_eq is None:
                acct["day_start_equity"] = round(equity, 6)
                day_start_eq = equity
            if day_start_eq > 0:
                eq_daily_loss = max(0.0, (day_start_eq - equity) / day_start_eq * 100.0)
            hwm = to_finite_float(acct.get("high_water_mark_equity"))
            if hwm is None or (equity > hwm and not acct.get("drawdown_halted")):
                hwm = equity
                acct["high_water_mark_equity"] = round(hwm, 6)
            dd = max(0.0, (hwm - equity) / hwm * 100.0) if (hwm and hwm > 0) else 0.0
            acct["current_drawdown_pct"] = round(dd, 4)
            if max_drawdown_pct > 0 and dd >= max_drawdown_pct - _EPS and not acct.get("drawdown_halted"):
                acct["drawdown_halted"] = True
                acct["drawdown_halted_at"] = now_dt.isoformat()

        eff_daily_loss = max(eq_daily_loss, max(0.0, -float(acct.get("daily_pnl_pct") or 0.0)))
        if max_daily_loss_pct > 0 and eff_daily_loss >= max_daily_loss_pct - _EPS and not acct.get("daily_loss_halted"):
            acct["daily_loss_halted"] = True
            acct["daily_loss_halted_at"] = now_dt.isoformat()

        self._save(state, now_dt)
        return dict(acct)

    def reset_circuit_breaker(
        self,
        account_id: str,
        *,
        reset_hwm_to_equity: float | None = None,
        clear_daily_halt: bool = True,
        clear_drawdown_halt: bool = True,
        clear_cooldown: bool = True,
        operator: str = "cli",
        reason: str = "",
        utc_offset_hours: float = 0.0,
        rollover_hour: int = 0,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Explicit operator unlock for latched account circuit breakers (must be audited by caller)."""
        now_dt = now.astimezone(timezone.utc) if isinstance(now, datetime) else datetime.now(timezone.utc)
        today = trading_day_key(now_dt, utc_offset_hours=utc_offset_hours, rollover_hour=rollover_hour)
        state = self._load()
        accts = state.setdefault("accounts", {})
        acct = accts.setdefault(account_id, {"trading_day": today, "utc_date": today})

        if clear_daily_halt:
            acct["daily_loss_halted"] = False
            acct["daily_loss_halted_at"] = None
            acct["daily_pnl_pct"] = 0.0
            if reset_hwm_to_equity is not None and reset_hwm_to_equity > 0:
                acct["day_start_equity"] = round(float(reset_hwm_to_equity), 6)
            else:
                acct["day_start_equity"] = None
        if clear_drawdown_halt:
            acct["drawdown_halted"] = False
            acct["drawdown_halted_at"] = None
            acct["current_drawdown_pct"] = 0.0
            if reset_hwm_to_equity is not None and reset_hwm_to_equity > 0:
                acct["high_water_mark_equity"] = round(float(reset_hwm_to_equity), 6)
            else:
                acct["high_water_mark_equity"] = None
        if clear_cooldown:
            acct["cooldown_until"] = None
            acct["consecutive_losses"] = 0
            acct["consecutive_loss_halted"] = False

        acct["last_reset_at"] = now_dt.isoformat()
        acct["last_reset_by"] = str(operator or "cli")[:64]
        acct["last_reset_reason"] = str(reason or "operator_reset")[:200]
        self._save(state, now_dt)
        return dict(acct)
