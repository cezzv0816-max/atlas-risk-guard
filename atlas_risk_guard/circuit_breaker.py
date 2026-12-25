"""Account-level circuit breakers & sliding-window order rate limiter (v2.0).

Protects against the #1 blowup mode in live trading and autonomous AI agents:
  - Daily realized/unrealized loss ceiling (`max_daily_loss_pct`)
  - High-water-mark equity drawdown halt (`max_drawdown_pct`)
  - Consecutive-loss cooldown pause (`max_consecutive_losses`, `consecutive_loss_cooldown_minutes`)
  - Sliding-window order submission rate limit (`max_orders_per_minute`) to stop runaway AI loops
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


def _atomic_write_json(path: pathlib.Path, payload: dict[str, Any], *, fsync: bool = False) -> None:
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
    """Tracks per-account daily PnL, HWM drawdown, consecutive losses, and 60s order rate."""

    def __init__(self, state_path: pathlib.Path | None = None, *, persist: bool = True, fsync: bool = False):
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

    def snapshot_for(
        self,
        account_id: str,
        strategy_id: str,
        *,
        equity_base: float | None,
        status: dict[str, Any],
        now: datetime,
    ) -> tuple[dict[str, Any], int]:
        """Build effective account-risk snapshot merging local ledger + authoritative `status.account_risk`.

        When both local state and authoritative `status.account_risk` provide metrics, takes the
        STRICT / WORSE value (larger loss, deeper drawdown, more consecutive losses) so neither
        side can mask an account drawdown.
        """
        state = self._load()
        today = now.date().isoformat()
        acct = dict((state.get("accounts") or {}).get(account_id) or {})

        if acct.get("utc_date") != today:
            local_daily_pnl = 0.0
        else:
            local_daily_pnl = float(acct.get("daily_pnl_pct") or 0.0)

        hwm = to_finite_float(acct.get("high_water_mark_equity"))
        local_dd = float(acct.get("current_drawdown_pct") or 0.0)
        if equity_base is not None and equity_base > 0:
            if hwm is None or equity_base > hwm:
                hwm = equity_base
            if hwm > 0:
                computed_dd = max(0.0, (hwm - equity_base) / hwm * 100.0)
                local_dd = max(local_dd, computed_dd)

        local_consec = int(acct.get("consecutive_losses") or 0)
        cooldown_until = acct.get("cooldown_until")
        cooldown_dt = parse_iso_utc(cooldown_until)
        cooldown_active = cooldown_dt is not None and cooldown_dt > now

        # Merge optional authoritative status.account_risk (stricter wins)
        ext = status.get("account_risk") if isinstance(status.get("account_risk"), dict) else {}
        ext_daily = to_finite_float(ext.get("daily_pnl_pct"))
        eff_daily_pnl = min(local_daily_pnl, ext_daily) if ext_daily is not None else local_daily_pnl

        ext_dd = to_finite_float(ext.get("drawdown_pct"))
        eff_dd = max(local_dd, abs(ext_dd)) if ext_dd is not None else local_dd

        ext_consec = ext.get("consecutive_losses")
        eff_consec = max(local_consec, int(ext_consec)) if isinstance(ext_consec, int) else local_consec

        # Sliding 60-second order rate per (account_id, strategy_id)
        rate_key = f"{account_id}:{strategy_id}"
        cutoff_ts = now.timestamp() - 60.0
        recent = [
            float(ts)
            for ts in ((state.get("order_rates") or {}).get(rate_key) or [])
            if isinstance(ts, (int, float)) and float(ts) >= cutoff_ts
        ]

        snap = {
            "utc_date": today,
            "daily_pnl_pct": round(eff_daily_pnl, 4),
            "daily_loss_pct": round(max(0.0, -eff_daily_pnl), 4),
            "high_water_mark_equity": round(hwm, 4) if hwm is not None else None,
            "drawdown_pct": round(eff_dd, 4),
            "consecutive_losses": eff_consec,
            "cooldown_active": cooldown_active,
            "cooldown_until": cooldown_until if cooldown_active else None,
        }
        return snap, len(recent)

    def record_order_attempt(
        self,
        account_id: str,
        strategy_id: str,
        *,
        equity_base: float | None,
        now: datetime,
    ) -> None:
        """Record an allowed order timestamp into the 60s sliding window & update HWM equity."""
        state = self._load()
        rate_key = f"{account_id}:{strategy_id}"
        cutoff_ts = now.timestamp() - 60.0
        rates = state.setdefault("order_rates", {})
        recent = [
            float(ts) for ts in (rates.get(rate_key) or [])
            if isinstance(ts, (int, float)) and float(ts) >= cutoff_ts
        ]
        recent.append(now.timestamp())
        rates[rate_key] = recent[-500:]

        if equity_base is not None and equity_base > 0:
            accts = state.setdefault("accounts", {})
            acct = accts.setdefault(account_id, {"utc_date": now.date().isoformat()})
            hwm = to_finite_float(acct.get("high_water_mark_equity"))
            if hwm is None or equity_base > hwm:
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
        max_consecutive_losses: int = 5,
        cooldown_minutes: float = 60.0,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Record a closed trade's realized PnL % to update daily loss, HWM drawdown, and loss streak."""
        now_dt = now or datetime.now(timezone.utc)
        today = now_dt.date().isoformat()
        state = self._load()
        accts = state.setdefault("accounts", {})
        acct = accts.setdefault(account_id, {})

        if acct.get("utc_date") != today:
            acct["utc_date"] = today
            acct["daily_pnl_pct"] = 0.0

        acct["daily_pnl_pct"] = round(float(acct.get("daily_pnl_pct") or 0.0) + float(pnl_pct), 6)

        if float(pnl_pct) < 0:
            streak = int(acct.get("consecutive_losses") or 0) + 1
            acct["consecutive_losses"] = streak
            if max_consecutive_losses > 0 and streak >= max_consecutive_losses and cooldown_minutes > 0:
                acct["cooldown_until"] = (now_dt + timedelta(minutes=cooldown_minutes)).isoformat()
        elif float(pnl_pct) > 0:
            acct["consecutive_losses"] = 0
            acct["cooldown_until"] = None

        if equity is not None and equity > 0:
            hwm = to_finite_float(acct.get("high_water_mark_equity"))
            if hwm is None or equity > hwm:
                hwm = equity
            acct["high_water_mark_equity"] = round(hwm, 6)
            acct["current_drawdown_pct"] = round(max(0.0, (hwm - equity) / hwm * 100.0), 4)

        self._save(state, now_dt)
        return dict(acct)
