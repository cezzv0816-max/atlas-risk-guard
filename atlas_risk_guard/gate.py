"""Atlas Risk Guard v2.0 — Modular Fail-Closed Pre-Trade Risk Gate Orchestrator.

Coordinates:
  - Serialized evaluation + in-flight reservation critical section (eliminates TOCTOU races)
  - Pluggable `Rule` pipeline (14 default rules + operator custom rules)
  - Account-level circuit breakers & sliding-window rate limiter
  - Unified receipt builder (zero duplicated SYSTEM_ERROR blocks)
  - Cross-process locked `O_APPEND + fsync` SHA-256 / optional HMAC audit chain
  - Zero-dependency Prometheus `/metrics` exposition
"""
from __future__ import annotations

import contextlib
from datetime import datetime, timezone
import json
import pathlib
import secrets
import threading
import time
from typing import Any, Callable, Iterator, Sequence

from ._version import __version__
from .audit import GENESIS_HASH, append_audit_record, read_audit_tail, resolve_hmac_key
from .circuit_breaker import AccountRiskStateStore
from .config import GateConfig, RULE_VERSION
from .entry_pause import REASON_ENTRY_PAUSE_INVALID, default_entry_pause_path, read_entry_pause
from .locking import timed_file_lock
from .loss_model import compute_loss_projection
from .models import (
    EvaluationContext,
    InstrumentId,
    RiskCheck,
    VALID_MODES,
    canonical_sha256,
    parse_iso_utc,
    sanitize_id,
    timestamp_age_seconds,
    to_finite_float,
)
from .reservation import ReservationLedger
from .rules import (
    AccountCircuitBreakerRule,
    EntryPauseRule,
    Rule,
    default_rule_pipeline,
    verify_reduce_only_order,
)

SCHEMA_VERSION = "atlas_pre_trade_check_v2"
LATENCY_BUCKETS = (0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 1.0)


class PreTradeRiskGate:
    """Modular, strict Fail-Closed pre-trade risk gate with atomic in-flight quota reservations."""

    def __init__(
        self,
        data_dir: pathlib.Path | str = "data",
        config: GateConfig | None = None,
        config_path: pathlib.Path | str | None = None,
        context_provider: Callable[[], tuple[dict[str, Any], dict[str, Any]]] | None = None,
        entry_pause_path: pathlib.Path | str | None = None,
        *,
        rules: Sequence[Rule] | None = None,
        extra_rules: Sequence[Rule] = (),
        hmac_key: str | bytes | None = None,
        fsync_audit: bool = True,
        persist_state: bool = True,
        lock_timeout_s: float = 10.0,
    ):
        self.data_dir = pathlib.Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.audit_path = self.data_dir / "pre_trade_audit.jsonl"
        self.audit_lock_path = self.data_dir / "pre_trade_audit.lock"
        self.state_lock_path = self.data_dir / "gate_state.lock"
        self.entry_pause_path = pathlib.Path(entry_pause_path) if entry_pause_path else default_entry_pause_path(self.data_dir)
        self.canary_path = self.data_dir / "preflight_canary.json"
        self.config_path = pathlib.Path(config_path) if config_path else None
        self._static_config = config or GateConfig()
        self._context_provider = context_provider
        self._rules: list[Rule] = list(rules) if rules is not None else default_rule_pipeline()
        self._rules.extend(extra_rules)
        self._hmac_key = resolve_hmac_key(hmac_key)
        self.fsync_audit = bool(fsync_audit)
        self.persist_state = bool(persist_state)
        self.lock_timeout_s = max(0.1, float(lock_timeout_s))

        self._reservations = ReservationLedger(
            self.data_dir / "inflight_reservations.json" if self.persist_state else None,
            persist=self.persist_state,
            fsync=bool(self._static_config.fsync_state),
        )
        self._account_state = AccountRiskStateStore(
            self.data_dir / "account_risk_state.json" if self.persist_state else None,
            persist=self.persist_state,
            fsync=bool(self._static_config.fsync_state),
        )

        self._lock = threading.Lock()
        self._started_monotonic = time.monotonic()
        self._last_audit_ts: str | None = None
        self._last_canary: dict[str, Any] | None = None
        self._seq = 0
        self._prev_hash = GENESIS_HASH

        # In-memory Prometheus counters (reset on process restart; durable log in pre_trade_audit.jsonl)
        self._req_counts: dict[tuple[str, str, str], int] = {}
        self._reject_counts: dict[tuple[str, str, str], int] = {}
        self._error_counts: dict[tuple[str, str], int] = {}
        self._latency_buckets: dict[float, int] = {b: 0 for b in LATENCY_BUCKETS}
        self._latency_count = 0
        self._latency_sum = 0.0

        self._bootstrap_chain_tail()

    def _bootstrap_chain_tail(self) -> None:
        try:
            seq, prev_hash, last_ts = read_audit_tail(self.audit_path)
            self._seq = seq
            self._prev_hash = prev_hash
            self._last_audit_ts = last_ts
        except Exception:
            pass

    @contextlib.contextmanager
    def _serialized_state_guard(self) -> Iterator[None]:
        """Serialize evaluate + reserve across both threads and processes to eliminate TOCTOU."""
        with self._lock:
            if self.persist_state:
                with timed_file_lock(self.state_lock_path, timeout_s=self.lock_timeout_s):
                    yield
            else:
                yield

    def register_rule(self, rule: Rule, *, index: int | None = None) -> None:
        with self._lock:
            if index is None:
                self._rules.append(rule)
            else:
                self._rules.insert(index, rule)

    def active_config(self) -> GateConfig:
        if self.config_path is not None:
            return GateConfig.from_file_fail_closed(self.config_path)
        try:
            self._static_config.validate()
            return self._static_config
        except Exception as exc:
            return GateConfig(config_error=f"Invalid in-memory GateConfig: {exc}")

    def entry_pause_status(self) -> dict[str, Any]:
        return read_entry_pause(path=self.entry_pause_path, data_dir=self.data_dir)

    def cached_canary_status(self) -> dict[str, Any] | None:
        if self._last_canary is not None:
            return self._last_canary
        if self.canary_path.is_file():
            try:
                data = json.loads(self.canary_path.read_text(encoding="utf-8"))
                return data if isinstance(data, dict) else None
            except Exception:
                return None
        return None

    def set_canary_status(self, report: dict[str, Any]) -> None:
        self._last_canary = report

    # --- Reservation & Account Outcome Lifecycle APIs ---

    def active_reservations(self, *, account_id: str | None = None, now: datetime | None = None) -> list[dict[str, Any]]:
        now_dt = now.astimezone(timezone.utc) if isinstance(now, datetime) else datetime.now(timezone.utc)
        cfg = self.active_config()
        exp_conf = bool(cfg.expire_confirmed_reservations_on_ttl) if cfg.config_error is None else False
        with self._serialized_state_guard():
            return self._reservations.list_all_active(now_dt, account_id=account_id, expire_confirmed_on_ttl=exp_conf)

    def confirm_reservation(
        self,
        identifier: str,
        *,
        account_id: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        """Mark an active reservation as `FILLED_PENDING_SNAPSHOT`.

        By default (`expire_confirmed_reservations_on_ttl=False`), the reserved quota stays held
        until an authoritative broker snapshot with `status.captured_at >= confirmed_at` arrives
        or an operator explicitly calls `release_reservation()`.
        """
        now_dt = now or datetime.now(timezone.utc)
        cfg = self.active_config()
        hold_s = max(cfg.reservation_ttl_seconds, cfg.context_max_age_seconds) if cfg.config_error is None else 120.0
        exp_conf = bool(cfg.expire_confirmed_reservations_on_ttl) if cfg.config_error is None else False
        with self._serialized_state_guard():
            if cfg.config_error is None:
                self._reservations.fsync = bool(cfg.fsync_state)
            return self._reservations.confirm(
                identifier, account_id=account_id, min_hold_seconds=hold_s, expire_confirmed_on_ttl=exp_conf, now=now_dt
            )

    def release_reservation(
        self,
        identifier: str,
        *,
        account_id: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        """Immediately release an active reservation by `reservation_id` or `client_order_id` (cancel/reject)."""
        now_dt = now or datetime.now(timezone.utc)
        cfg = self.active_config()
        with self._serialized_state_guard():
            if cfg.config_error is None:
                self._reservations.fsync = bool(cfg.fsync_state)
            return self._reservations.release(identifier, account_id=account_id, now=now_dt)

    def record_trade_outcome(
        self,
        account_id: str,
        *,
        pnl_pct: float,
        equity: float | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Update account-level daily loss %, HWM drawdown %, and consecutive-loss cooldown (operator/OMS role)."""
        acct = sanitize_id(account_id, "default")
        cfg = self.active_config()
        with self._serialized_state_guard():
            if cfg.config_error is None:
                self._account_state.fsync = bool(cfg.fsync_state)
            return self._account_state.record_trade_outcome(
                acct,
                pnl_pct=pnl_pct,
                equity=equity,
                max_daily_loss_pct=cfg.max_daily_loss_pct,
                max_drawdown_pct=cfg.max_drawdown_pct,
                max_consecutive_losses=cfg.max_consecutive_losses,
                cooldown_minutes=cfg.consecutive_loss_cooldown_minutes,
                utc_offset_hours=cfg.trading_day_utc_offset_hours,
                rollover_hour=cfg.trading_day_rollover_hour,
                now=now,
            )

    def reset_account_circuit_breakers(
        self,
        account_id: str,
        *,
        reset_hwm_to_equity: float | None = None,
        clear_daily_halt: bool = True,
        clear_drawdown_halt: bool = True,
        clear_cooldown: bool = True,
        operator: str = "cli",
        reason: str = "",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Explicitly unlock latched account circuit breakers and append an audited receipt to the hash chain."""
        acct = sanitize_id(account_id, "default")
        now_dt = now.astimezone(timezone.utc) if isinstance(now, datetime) else datetime.now(timezone.utc)
        cfg = self.active_config()
        cfg_sha = cfg.canonical_sha256() if cfg.config_error is None else None
        with self._serialized_state_guard():
            if cfg.config_error is None:
                self._account_state.fsync = bool(cfg.fsync_state)
            updated = self._account_state.reset_circuit_breaker(
                acct,
                reset_hwm_to_equity=reset_hwm_to_equity,
                clear_daily_halt=clear_daily_halt,
                clear_drawdown_halt=clear_drawdown_halt,
                clear_cooldown=clear_cooldown,
                operator=operator,
                reason=reason,
                utc_offset_hours=cfg.trading_day_utc_offset_hours,
                rollover_hour=cfg.trading_day_rollover_hour,
                now=now_dt,
            )
            audit_rec = {
                "schema": SCHEMA_VERSION,
                "request_id": "rst_" + secrets.token_hex(6),
                "rule_version": RULE_VERSION,
                "config_sha256": cfg_sha,
                "checked_at": now_dt.isoformat(),
                "mode": cfg.mode,
                "account_id": acct,
                "strategy_id": "operator",
                "decision": "OPERATOR_ACCOUNT_RESET",
                "outcome_type": "OPERATOR_ACTION",
                "allow": True,
                "would_block": False,
                "operator": str(operator or "cli")[:64],
                "reason": str(reason or "operator_reset")[:200],
                "clear_daily_halt": bool(clear_daily_halt),
                "clear_drawdown_halt": bool(clear_drawdown_halt),
                "clear_cooldown": bool(clear_cooldown),
                "reset_hwm_to_equity": reset_hwm_to_equity,
            }
            seq, entry_hash = append_audit_record(
                self.audit_path,
                self.audit_lock_path,
                audit_rec,
                hmac_key=self._hmac_key,
                fsync=self.fsync_audit,
                lock_timeout_s=self.lock_timeout_s,
            )
            self._seq = seq
            self._prev_hash = entry_hash
            self._last_audit_ts = audit_rec["checked_at"]
            return {"ok": True, "account_id": acct, "account_state": updated, "audit": audit_rec.get("audit")}

    def health_snapshot(self) -> dict[str, Any]:
        cfg = self.active_config()
        ep = self.entry_pause_status()
        canary = self.cached_canary_status()
        healthy = cfg.config_error is None and ep.get("status") != "INVALID_FAIL_CLOSED"
        return {
            "ok": healthy,
            "status": "READY" if healthy else "DEGRADED_FAIL_CLOSED",
            "version": __version__,
            "rule_version": RULE_VERSION,
            "mode": cfg.mode,
            "config_healthy": cfg.config_error is None,
            "config_sha256": cfg.canonical_sha256() if cfg.config_error is None else None,
            "config_error": cfg.config_error,
            "has_context_provider": self._context_provider is not None,
            "audit_hmac_enabled": self._hmac_key is not None,
            "reservations_enabled": cfg.enable_reservations,
            "overdue_confirmed_reservations": self._reservations.overdue_confirmed_count(datetime.now(timezone.utc)),
            "rule_count": len(self._rules),
            "entry_pause": ep,
            "preflight_canary": canary,
            "uptime_seconds": round(time.monotonic() - self._started_monotonic, 2),
            "last_audit_ts": self._last_audit_ts,
            "audit_seq": self._seq,
        }

    # --- Context Helpers ---

    def _extract_live_context(self) -> tuple[dict[str, Any], dict[str, Any]]:
        if not self._context_provider:
            return {}, {}
        status, news = self._context_provider()
        return (status if isinstance(status, dict) else {}), (news if isinstance(news, dict) else {})

    @staticmethod
    def _live_positions(status: dict[str, Any]) -> list[dict[str, Any]] | None:
        op = status.get("operator_summary")
        if not isinstance(op, dict):
            return None
        pe = op.get("position_exposure")
        if not isinstance(pe, dict):
            return None
        rows = pe.get("rows")
        if not isinstance(rows, list):
            return None
        return [r for r in rows if isinstance(r, dict)]

    @staticmethod
    def _live_equity(status: dict[str, Any], *, base_ccy: str = "USD") -> tuple[float | None, str | None]:
        """Extract authoritative account equity and its currency.

        Prefers account-level summary (`equity` / `total_wallet_balance`) over scanning individual
        `assets` rows so multi-asset/unified margin dust balances never shadow total equity.
        """
        op = status.get("operator_summary") or {}
        bal = op.get("account_balance") or {}
        if not isinstance(bal, dict):
            return None, None
        bal_ccy = str(bal.get("currency") or bal.get("ccy") or "").strip().upper()[:12] or None

        summary_eq = to_finite_float(bal.get("equity") if bal.get("equity") is not None else bal.get("total_wallet_balance"))
        if summary_eq is not None and summary_eq > 0:
            return summary_eq, bal_ccy

        target = str(bal_ccy or base_ccy or "USD").strip().upper()
        usd_equiv = ("USD", "USDT", "USDC")
        allowed_assets = (target,) if target not in usd_equiv else (target, *[c for c in usd_equiv if c != target])
        assets = [a for a in (bal.get("assets") or []) if isinstance(a, dict)]
        for want in allowed_assets:
            for asset in assets:
                if str(asset.get("asset") or "").strip().upper() == want:
                    v = to_finite_float(asset.get("marginBalance") or asset.get("walletBalance"))
                    if v is not None and v > 0:
                        return v, want
        return None, bal_ccy

    @staticmethod
    def _status_captured_at(status: dict[str, Any]) -> datetime | None:
        for raw in (status.get("captured_at"), status.get("checked_at")):
            dt = parse_iso_utc(raw)
            if dt is not None:
                return dt
        return None

    @staticmethod
    def _status_age_seconds(status: dict[str, Any], now: datetime) -> float | None:
        for raw in (status.get("captured_at"), status.get("checked_at")):
            age = timestamp_age_seconds(raw, now)
            if age is not None:
                return age
        return None

    @staticmethod
    def _news_age_seconds(news: dict[str, Any], now: datetime) -> float | None:
        for raw in (news.get("checked_at"), news.get("captured_at")):
            age = timestamp_age_seconds(raw, now)
            if age is not None:
                return age
        return None

    # --- Unified Receipt Builder & Audit Commit ---

    def _build_receipt(
        self,
        *,
        req_id: str,
        now: datetime,
        elapsed_s: float,
        mode: str,
        config_sha256: str | None,
        account_id: str,
        strategy_id: str,
        client_order_id: str | None,
        instrument: InstrumentId,
        side: str,
        sector: str,
        ccy: str,
        allow: bool,
        would_block: bool,
        decision: str,
        outcome_type: str,
        checks: list[RiskCheck],
        applied_overrides: list[str],
        reservation: dict[str, Any] | None = None,
        mode_override_ignored: bool = False,
        request_positions_ignored: bool = False,
        reference_price_source: str | None = None,
        reduce_only: bool = False,
    ) -> dict[str, Any]:
        failed = [c for c in checks if not c.passed]
        failed_codes = [c.code for c in failed]
        blocked_by = [] if allow else failed_codes
        shadow_blocked_by = failed_codes if (allow and would_block) else []
        receipt: dict[str, Any] = {
            "schema": SCHEMA_VERSION,
            "request_id": req_id,
            "rule_version": RULE_VERSION,
            "config_sha256": config_sha256,
            "checked_at": now.isoformat(),
            "latency_ms": round(elapsed_s * 1000.0, 3),
            "mode": mode,
            "account_id": account_id,
            "strategy_id": strategy_id,
            "client_order_id": client_order_id,
            "instrument": instrument.canonical_key,
            "venue": instrument.venue or None,
            "symbol": instrument.symbol,
            "asset_class": instrument.asset_class,
            "side": side,
            "sector": sector,
            "ccy": ccy,
            "allow": allow,
            "would_block": would_block,
            "decision": decision,
            "outcome_type": outcome_type,
            "fail_mode": "fail_closed",
            "blocked_by": blocked_by,
            "shadow_blocked_by": shadow_blocked_by,
            "applied_overrides": applied_overrides,
            "violations": [c.to_violation_dict() for c in failed],
            "checks": [c.to_check_dict() for c in checks],
        }
        if reservation is not None:
            receipt["reservation"] = reservation
        if reference_price_source is not None:
            receipt["reference_price_source"] = reference_price_source
        if reduce_only:
            receipt["reduce_only"] = True
        if mode_override_ignored:
            receipt["mode_override_ignored"] = True
        if request_positions_ignored:
            receipt["request_positions_ignored"] = True
        return receipt

    def _finalize_and_commit(self, receipt: dict[str, Any], elapsed_s: float, *, dry_run: bool) -> dict[str, Any]:
        if dry_run:
            return receipt
        try:
            seq, entry_hash = append_audit_record(
                self.audit_path,
                self.audit_lock_path,
                receipt,
                hmac_key=self._hmac_key,
                fsync=self.fsync_audit,
                lock_timeout_s=self.lock_timeout_s,
            )
            self._seq = seq
            self._prev_hash = entry_hash
            self._last_audit_ts = receipt.get("checked_at")
        except Exception as exc:
            err_msg = f"Audit log append failed: {type(exc).__name__}: {exc}"
            # Release any reservation if audit persistence failed (Fail-Closed!)
            resv = receipt.get("reservation")
            if isinstance(resv, dict) and resv.get("reservation_id"):
                try:
                    self._reservations.release(str(resv["reservation_id"]), account_id=receipt.get("account_id"))
                except Exception:
                    pass
                receipt.pop("reservation", None)
            receipt["allow"] = False
            receipt["would_block"] = True
            receipt["decision"] = "ERROR"
            receipt["outcome_type"] = "SYSTEM_ERROR"
            receipt["blocked_by"] = ["AUDIT_WRITE_FAILED_FAIL_CLOSED"]
            receipt["shadow_blocked_by"] = []
            receipt.setdefault("violations", []).append({
                "policy": "SYSTEM_AUDIT",
                "code": "AUDIT_WRITE_FAILED_FAIL_CLOSED",
                "reason": err_msg,
                "details": {"fail_mode": "fail_closed"},
            })

        acct = receipt.get("account_id", "default")
        mode = receipt.get("mode", "enforce")
        dec = receipt.get("decision", "DENY")
        otype = receipt.get("outcome_type", "BUSINESS_REJECT")
        self._req_counts[(mode, dec, acct)] = self._req_counts.get((mode, dec, acct), 0) + 1
        if otype == "SYSTEM_ERROR":
            for code in receipt.get("blocked_by") or ["SYSTEM_ERROR"]:
                self._error_counts[(code, acct)] = self._error_counts.get((code, acct), 0) + 1
        elif receipt.get("would_block"):
            for code in receipt.get("blocked_by") or receipt.get("shadow_blocked_by") or []:
                self._reject_counts[(code, otype, acct)] = self._reject_counts.get((code, otype, acct), 0) + 1
        self._latency_count += 1
        self._latency_sum += elapsed_s
        for b in LATENCY_BUCKETS:
            if elapsed_s <= b:
                self._latency_buckets[b] += 1
        return receipt

    # --- Main Evaluation Entrypoint ---

    def evaluate(self, payload: dict[str, Any], *, dry_run: bool = False, now: datetime | None = None) -> dict[str, Any]:
        t0 = time.perf_counter()
        now_dt = now.astimezone(timezone.utc) if isinstance(now, datetime) else datetime.now(timezone.utc)
        req_id = "ptc_" + secrets.token_hex(6)
        safe_payload = payload if isinstance(payload, dict) else {}

        account_id = sanitize_id(safe_payload.get("account_id") or safe_payload.get("tenant_id"), "default")
        strategy_id = sanitize_id(safe_payload.get("strategy_id"), "default")
        raw_coid = safe_payload.get("client_order_id")
        client_order_id = sanitize_id(raw_coid, "", max_len=64) if raw_coid else None
        instrument = InstrumentId.from_payload(safe_payload)
        raw_side = str(safe_payload.get("side") or safe_payload.get("direction") or "").strip().upper()
        side = "LONG" if raw_side in ("BUY", "LONG") else ("SHORT" if raw_side in ("SELL", "SHORT") else raw_side)
        raw_req_ccy = safe_payload.get("ccy") or safe_payload.get("account_ccy")
        req_ccy = str(raw_req_ccy).strip().upper()[:12] if raw_req_ccy is not None and str(raw_req_ccy).strip() else None
        raw_quote_ccy = safe_payload.get("quote_ccy")
        req_quote_ccy = str(raw_quote_ccy).strip().upper()[:12] if raw_quote_ccy is not None and str(raw_quote_ccy).strip() else None
        ccy = str(self._static_config.base_ccy or "USD").strip().upper()[:12] or "USD"
        reduce_only = bool(safe_payload.get("reduce_only", False))

        # Fetch live context OUTSIDE the serialized state lock so slow broker I/O never stalls concurrent orders!
        prefetched_status: dict[str, Any] = {}
        prefetched_news: dict[str, Any] = {}
        ctx_fetch_error: Exception | None = None
        if self._context_provider is not None:
            try:
                prefetched_status, prefetched_news = self._extract_live_context()
            except Exception as exc:
                ctx_fetch_error = exc

        with self._serialized_state_guard():
            # 1. Config & entry_pause system fail-closed checks
            base_cfg = self.active_config()
            cfg, applied_overrides = (
                (base_cfg, [])
                if base_cfg.config_error is not None
                else base_cfg.resolve_for(account_id, strategy_id, instrument.lookup_keys())
            )
            sector = cfg.resolve_sector(instrument.lookup_keys()) if cfg.config_error is None else "other"

            def _sys_err(rule: str, code: str, detail: str, cfg_sha: str | None = None, eff_mode: str = "enforce") -> dict[str, Any]:
                elapsed_s = time.perf_counter() - t0
                rc = self._build_receipt(
                    req_id=req_id, now=now_dt, elapsed_s=elapsed_s, mode=eff_mode, config_sha256=cfg_sha,
                    account_id=account_id, strategy_id=strategy_id, client_order_id=client_order_id,
                    instrument=instrument, side=side, sector=sector, ccy=ccy,
                    allow=False, would_block=True, decision="ERROR", outcome_type="SYSTEM_ERROR",
                    checks=[RiskCheck(rule, False, code, detail, {"fail_mode": "fail_closed"})],
                    applied_overrides=applied_overrides,
                    reduce_only=reduce_only,
                )
                return self._finalize_and_commit(rc, elapsed_s, dry_run=dry_run)

            if cfg.config_error is not None:
                return _sys_err("SYSTEM_CONFIG", "CONFIG_INVALID_FAIL_CLOSED", cfg.config_error)

            self._reservations.fsync = bool(cfg.fsync_state)
            self._account_state.fsync = bool(cfg.fsync_state)

            config_sha256 = cfg.canonical_sha256()
            ep = self.entry_pause_status()
            if ep.get("status") == "INVALID_FAIL_CLOSED":
                return _sys_err(
                    "ENTRY_PAUSE", REASON_ENTRY_PAUSE_INVALID,
                    str(ep.get("reason") or REASON_ENTRY_PAUSE_INVALID), cfg_sha=config_sha256,
                )

            # Resolve effective mode (callers cannot downgrade enforce -> shadow unless explicitly enabled)
            req_mode = str(safe_payload.get("mode") or "").strip().lower()
            mode_override_ignored = False
            if req_mode in VALID_MODES:
                if cfg.allow_request_mode_override:
                    mode = req_mode
                else:
                    mode = cfg.mode
                    mode_override_ignored = req_mode != cfg.mode
            else:
                mode = cfg.mode

            if ctx_fetch_error is not None:
                return _sys_err(
                    "SYSTEM_CONTEXT", "CONTEXT_PROVIDER_ERROR_FAIL_CLOSED",
                    f"Context provider failed: {type(ctx_fetch_error).__name__}: {ctx_fetch_error}",
                    cfg_sha=config_sha256, eff_mode=mode,
                )
            status, news = prefetched_status, prefetched_news
            status_captured_at = self._status_captured_at(status) if self._context_provider is not None else None

            try:
                active_resvs = (
                    self._reservations.active_for_account(
                        account_id,
                        now_dt,
                        status_captured_at=status_captured_at,
                        expire_confirmed_on_ttl=cfg.expire_confirmed_reservations_on_ttl,
                        persist_pruned=not dry_run,
                    )
                    if cfg.enable_reservations
                    else []
                )
            except Exception as exc:
                return _sys_err(
                    "SYSTEM_RESERVATION", "RESERVATION_STATE_CORRUPT_FAIL_CLOSED",
                    f"Reservation ledger failed: {type(exc).__name__}: {exc}", cfg_sha=config_sha256, eff_mode=mode,
                )

            # Resolve authoritative equity AND authoritative account base currency AFTER cfg.resolve_for()!
            live_equity = None
            live_equity_ccy: str | None = None
            if self._context_provider is not None:
                live_equity, live_equity_ccy = self._live_equity(status, base_ccy=cfg.base_ccy)

            auth_account_ccy = str(live_equity_ccy or cfg.base_ccy or "USD").strip().upper()[:12] or "USD"
            ccy = auth_account_ccy

            # Parse sizing, authoritative contract_multiplier, authoritative FX, reference price & exchange filters
            entry = to_finite_float(safe_payload.get("entry_price"))
            stop = to_finite_float(safe_payload.get("stop_price"))
            qty = to_finite_float(safe_payload.get("quantity"))

            raw_not_val = safe_payload.get("notional")
            if raw_not_val is None:
                raw_not_val = safe_payload.get("notional_usdt")
            raw_notional = to_finite_float(raw_not_val)

            filter_error: str | None = None
            notional_mismatch_error: str | None = None
            fx_or_multiplier_error: tuple[str, str] | None = None

            # Anti-spoofing Path B: caller cannot override account base currency `ccy` to collapse FX to 1.0!
            if req_ccy is not None and req_ccy != auth_account_ccy:
                if cfg.trust_request_fx_and_multiplier:
                    ccy = req_ccy
                else:
                    fx_or_multiplier_error = (
                        "ACCOUNT_CCY_MISMATCH_FAIL_CLOSED",
                        f"caller ccy {req_ccy!r} disagrees with authoritative account base_ccy {auth_account_ccy!r}",
                    )

            # Resolve authoritative instrument_specs (status overrides / merges config)
            cfg_spec = cfg.resolve_instrument_spec(instrument.lookup_keys())
            status_specs = status.get("instrument_specs") if isinstance(status.get("instrument_specs"), dict) else {}
            auth_spec: dict[str, Any] = dict(cfg_spec)
            for lk in instrument.lookup_keys():
                st_sp = status_specs.get(lk)
                if isinstance(st_sp, dict):
                    auth_spec.update(st_sp)
                    break

            # Anti-spoofing Path A: caller cannot pick an arbitrary foreign `quote_ccy` (e.g. "CNY") on an
            # instrument lacking an authoritative `instrument_specs.quote_ccy` to shrink notional via `fx_rates`!
            spec_qccy = str(auth_spec.get("quote_ccy") or "").strip().upper()
            if spec_qccy:
                if req_quote_ccy is not None and req_quote_ccy != spec_qccy and fx_or_multiplier_error is None:
                    fx_or_multiplier_error = (
                        "QUOTE_CCY_MISMATCH_FAIL_CLOSED",
                        f"caller quote_ccy {req_quote_ccy!r} disagrees with authoritative spec {spec_qccy!r}",
                    )
                quote_ccy = spec_qccy
            else:
                if req_quote_ccy is not None and req_quote_ccy != ccy:
                    if cfg.trust_request_fx_and_multiplier:
                        quote_ccy = req_quote_ccy
                    else:
                        if fx_or_multiplier_error is None:
                            fx_or_multiplier_error = (
                                "INSTRUMENT_QUOTE_CCY_UNSPECIFIED_FAIL_CLOSED",
                                f"caller quote_ccy {req_quote_ccy!r} (!= {ccy!r}) rejected because "
                                f"{instrument.canonical_key} has no authoritative instrument_specs.quote_ccy",
                            )
                        quote_ccy = ccy
                else:
                    quote_ccy = ccy

            # Authoritative contract_multiplier enforcement (caller can NEVER shrink multiplier!)
            auth_mult = to_finite_float(auth_spec.get("contract_multiplier"))
            raw_mult = safe_payload.get("contract_multiplier")
            req_mult = to_finite_float(raw_mult) if raw_mult is not None else None
            mult = 1.0
            if raw_mult is not None and (req_mult is None or req_mult <= 0):
                filter_error = "contract_multiplier must be a positive number"
            elif auth_mult is not None and auth_mult > 0:
                if req_mult is not None and (
                    req_mult < auth_mult - 1e-9 or abs(req_mult - auth_mult) / auth_mult > 1e-6
                ):
                    if fx_or_multiplier_error is None:
                        fx_or_multiplier_error = (
                            "CONTRACT_MULTIPLIER_MISMATCH_FAIL_CLOSED",
                            f"caller contract_multiplier {req_mult} disagrees with authoritative spec {auth_mult}",
                        )
                mult = max(auth_mult, req_mult) if req_mult is not None else auth_mult
            elif req_mult is not None:
                if abs(req_mult - 1.0) > 1e-9 and not cfg.trust_request_fx_and_multiplier:
                    if fx_or_multiplier_error is None:
                        fx_or_multiplier_error = (
                            "CONTRACT_MULTIPLIER_UNTRUSTED_FAIL_CLOSED",
                            f"caller contract_multiplier {req_mult} rejected without authoritative instrument_specs "
                            "(configure instrument_specs or explicitly set trust_request_fx_and_multiplier=True)",
                        )
                mult = req_mult

            # Authoritative FX rate enforcement (caller can NEVER pass fx_rate=0.0001 to shrink notional!)
            status_fx_rates = status.get("fx_rates") if isinstance(status.get("fx_rates"), dict) else None
            auth_fx = cfg.resolve_fx_rate(quote_ccy, ccy, status_fx_rates)
            raw_fx = safe_payload.get("fx_rate")
            req_fx = to_finite_float(raw_fx) if raw_fx is not None else None
            fx_rate = 1.0
            if raw_fx is not None and (req_fx is None or req_fx <= 0):
                filter_error = "fx_rate must be a positive number"
            elif auth_fx is not None and auth_fx > 0:
                if req_fx is not None:
                    if not cfg.trust_request_fx_and_multiplier and (
                        req_fx < auth_fx - 1e-9 or abs(req_fx - auth_fx) / auth_fx > 0.01
                    ):
                        if fx_or_multiplier_error is None:
                            fx_or_multiplier_error = (
                                "FX_RATE_UNTRUSTED_OR_MISMATCH_FAIL_CLOSED",
                                f"caller fx_rate {req_fx} disagrees with authoritative {quote_ccy}/{ccy} rate {auth_fx}",
                            )
                    fx_rate = max(auth_fx, req_fx)
                else:
                    fx_rate = auth_fx
            else:
                if cfg.trust_request_fx_and_multiplier and req_fx is not None and req_fx > 0:
                    fx_rate = req_fx
                elif fx_or_multiplier_error is None:
                    fx_or_multiplier_error = (
                        "FX_RATE_UNAVAILABLE_FAIL_CLOSED",
                        f"no authoritative fx_rate configured or provided in status.fx_rates for {quote_ccy}/{ccy}",
                    )

            if qty is not None and qty > 0 and entry is not None and entry > 0:
                computed_not = abs(qty) * mult * entry
                if raw_notional is None or raw_notional <= 0:
                    raw_notional = computed_not
                elif abs(raw_notional - computed_not) / max(raw_notional, computed_not) > 0.01:
                    notional_mismatch_error = (
                        f"supplied notional ({raw_notional:.4f}) disagrees with "
                        f"quantity*contract_multiplier*entry_price ({computed_not:.4f}) by >1%"
                    )

            cfg_flt = cfg.resolve_exchange_filter(instrument.lookup_keys())
            cfg_min_not = to_finite_float(cfg_flt.get("min_notional"))
            cfg_step = to_finite_float(cfg_flt.get("step_size"))
            raw_req_min = safe_payload.get("min_notional")
            raw_req_step = safe_payload.get("step_size")
            req_min_not = to_finite_float(raw_req_min)
            req_step = to_finite_float(raw_req_step)
            if (raw_req_min is not None and (req_min_not is None or req_min_not < 0)) or (
                raw_req_step is not None and (req_step is None or req_step < 0)
            ):
                filter_error = "min_notional and step_size must be non-negative finite numbers"

            # Authoritative equity resolution
            raw_eq = safe_payload.get("equity")
            if raw_eq is None:
                raw_eq = safe_payload.get("equity_usdt")
            req_equity = to_finite_float(raw_eq)
            if self._context_provider is not None and not cfg.trust_request_equity:
                equity_base = live_equity
            else:
                equity_base = req_equity if (req_equity is not None and req_equity > 0) else live_equity

            # Reference mark price (authoritative status.reference_prices ALWAYS takes precedence)
            ref_prices = status.get("reference_prices") if isinstance(status.get("reference_prices"), dict) else {}
            mark_price = None
            reference_price_source = "MISSING"
            for lk in instrument.lookup_keys():
                mp = to_finite_float(ref_prices.get(lk))
                if mp is not None and mp > 0:
                    mark_price = mp
                    reference_price_source = "AUTHORITATIVE_CONTEXT"
                    break
            if mark_price is None:
                req_mp = to_finite_float(safe_payload.get("mark_price") or safe_payload.get("reference_price"))
                if req_mp is not None and req_mp > 0:
                    mark_price = req_mp
                    reference_price_source = "REQUEST_UNTRUSTED"

            # Stop distance %
            stop_pct: float | None = None
            if entry is not None and entry > 0 and stop is not None and stop > 0:
                if (side == "LONG" and stop < entry) or (side == "SHORT" and stop > entry):
                    stop_pct = abs(entry - stop) / entry * 100.0

            loss_calc = None
            if raw_notional is not None and raw_notional > 0 and not filter_error:
                loss_calc = compute_loss_projection(
                    raw_notional_quote=raw_notional,
                    entry_price=entry,
                    stop_pct=stop_pct,
                    equity_base=equity_base,
                    contract_multiplier=mult,
                    fx_rate=fx_rate,
                    cfg_min_notional=cfg_min_not,
                    cfg_step_size=cfg_step,
                    req_min_notional=req_min_not,
                    req_step_size=req_step,
                    estimated_fee_bps=cfg.estimated_fee_bps,
                    estimated_slippage_bps=cfg.estimated_slippage_bps,
                    gap_risk_multiplier=cfg.gap_risk_multiplier,
                )

            # Canonical full-order fingerprint for strict idempotency (covers ALL risk-relevant fields!)
            request_fingerprint = canonical_sha256({
                "account_id": account_id,
                "strategy_id": strategy_id,
                "instrument_key": instrument.canonical_key,
                "side": side,
                "reduce_only": reduce_only,
                "entry_price": round(entry, 8) if entry is not None else None,
                "stop_price": round(stop, 8) if stop is not None else None,
                "quantity": round(qty, 8) if qty is not None else None,
                "notional_base": round(loss_calc.effective_notional_base, 6) if loss_calc is not None else None,
                "ccy": ccy,
                "quote_ccy": quote_ccy,
                "fx_rate": round(fx_rate, 8),
                "contract_multiplier": round(mult, 8),
                "min_notional": round(req_min_not, 8) if req_min_not is not None else None,
                "step_size": round(req_step, 8) if req_step is not None else None,
                "config_sha256": config_sha256,
            })

            # Positions resolution (authoritative when context_provider attached)
            request_positions_ignored = False
            if self._context_provider is not None:
                if cfg.trust_request_positions and isinstance(safe_payload.get("open_positions"), list):
                    live_pos: list[dict[str, Any]] | None = [p for p in safe_payload["open_positions"] if isinstance(p, dict)]
                else:
                    if safe_payload.get("open_positions") is not None:
                        request_positions_ignored = True
                    live_pos = self._live_positions(status)
            else:
                raw_pos = safe_payload.get("open_positions")
                live_pos = [p for p in raw_pos if isinstance(p, dict)] if isinstance(raw_pos, list) else None

            try:
                acct_snap, recent_orders_1m = self._account_state.snapshot_for(
                    account_id,
                    strategy_id,
                    equity_base=equity_base,
                    status=status,
                    now=now_dt,
                    max_daily_loss_pct=cfg.max_daily_loss_pct,
                    max_drawdown_pct=cfg.max_drawdown_pct,
                    utc_offset_hours=cfg.trading_day_utc_offset_hours,
                    rollover_hour=cfg.trading_day_rollover_hour,
                    persist_updates=not dry_run,
                )
            except Exception as exc:
                return _sys_err(
                    "SYSTEM_ACCOUNT_STATE", "ACCOUNT_RISK_STATE_CORRUPT_FAIL_CLOSED",
                    f"Account risk state failed: {type(exc).__name__}: {exc}", cfg_sha=config_sha256, eff_mode=mode,
                )

            ctx = EvaluationContext(
                request_id=req_id,
                now=now_dt,
                payload=safe_payload,
                account_id=account_id,
                strategy_id=strategy_id,
                client_order_id=client_order_id,
                instrument=instrument,
                side=side,
                sector=sector,
                ccy=ccy,
                quote_ccy=quote_ccy,
                entry_price=entry,
                stop_price=stop,
                mark_price=mark_price,
                reference_price_source=reference_price_source,
                reduce_only=reduce_only,
                quantity=qty,
                contract_multiplier=mult,
                fx_rate=fx_rate,
                equity_base=equity_base,
                loss_calc=loss_calc,
                filter_error=filter_error,
                notional_mismatch_error=notional_mismatch_error,
                fx_or_multiplier_error=fx_or_multiplier_error,
                config=cfg,
                mode=mode,
                applied_overrides=applied_overrides,
                has_context_provider=self._context_provider is not None,
                status=status,
                news=news,
                status_captured_at=status_captured_at,
                status_age_s=self._status_age_seconds(status, now_dt) if self._context_provider is not None else None,
                news_age_s=self._news_age_seconds(news, now_dt) if self._context_provider is not None else None,
                live_positions=live_pos,
                active_reservations=active_resvs,
                entry_pause=ep,
                account_risk_snapshot=acct_snap,
                recent_order_count_1m=recent_orders_1m,
                recent_reduce_order_count_1m=int(acct_snap.get("recent_reduce_orders_1m") or 0),
                mode_override_ignored=mode_override_ignored,
                request_positions_ignored=request_positions_ignored,
                stop_pct=stop_pct,
            )

            # Client order ID idempotency / duplicate-conflict check (for BOTH entry & reduce_only!)
            if cfg.enable_reservations and client_order_id and not dry_run:
                idem_status, existing_resv = self._reservations.check_idempotency(
                    account_id=account_id,
                    client_order_id=client_order_id,
                    request_fingerprint=request_fingerprint,
                    now=now_dt,
                    status_captured_at=status_captured_at,
                    expire_confirmed_on_ttl=cfg.expire_confirmed_reservations_on_ttl,
                )
                if idem_status == "IDEMPOTENT_HIT" and existing_resv is not None:
                    if not reduce_only:
                        guard_checks = EntryPauseRule().evaluate(ctx) + AccountCircuitBreakerRule().evaluate(ctx)
                        guard_failed = [c for c in guard_checks if not c.passed]
                        if guard_failed:
                            elapsed_s = time.perf_counter() - t0
                            allow_id = mode == "shadow"
                            rc = self._build_receipt(
                                req_id=req_id, now=now_dt, elapsed_s=elapsed_s, mode=mode, config_sha256=config_sha256,
                                account_id=account_id, strategy_id=strategy_id, client_order_id=client_order_id,
                                instrument=instrument, side=side, sector=sector, ccy=ccy,
                                allow=allow_id, would_block=True,
                                decision="SHADOW_ALLOW" if allow_id else "DENY",
                                outcome_type="BUSINESS_REJECT",
                                checks=guard_checks, applied_overrides=applied_overrides,
                                mode_override_ignored=mode_override_ignored,
                                reference_price_source=reference_price_source,
                            )
                            return self._finalize_and_commit(rc, elapsed_s, dry_run=False)
                    elapsed_s = time.perf_counter() - t0
                    rc = self._build_receipt(
                        req_id=req_id, now=now_dt, elapsed_s=elapsed_s, mode=mode, config_sha256=config_sha256,
                        account_id=account_id, strategy_id=strategy_id, client_order_id=client_order_id,
                        instrument=instrument, side=side, sector=sector, ccy=ccy,
                        allow=True, would_block=False, decision="IDEMPOTENT_ALLOW", outcome_type="PASS",
                        checks=[RiskCheck("IDEMPOTENCY", True, "IDEMPOTENT_RESERVATION_REUSED",
                                          f"reused active reservation {existing_resv['reservation_id']}")],
                        applied_overrides=applied_overrides, reservation=existing_resv,
                        mode_override_ignored=mode_override_ignored,
                        reference_price_source=reference_price_source,
                        reduce_only=reduce_only,
                    )
                    return self._finalize_and_commit(rc, elapsed_s, dry_run=False)
                if idem_status == "CONFLICT" and existing_resv is not None:
                    elapsed_s = time.perf_counter() - t0
                    rc = self._build_receipt(
                        req_id=req_id, now=now_dt, elapsed_s=elapsed_s, mode=mode, config_sha256=config_sha256,
                        account_id=account_id, strategy_id=strategy_id, client_order_id=client_order_id,
                        instrument=instrument, side=side, sector=sector, ccy=ccy,
                        allow=False, would_block=True, decision="DENY", outcome_type="BUSINESS_REJECT",
                        checks=[RiskCheck("IDEMPOTENCY", False, "DUPLICATE_CLIENT_ORDER_ID_CONFLICT",
                                          f"client_order_id {client_order_id!r} already reserved with different parameters",
                                          {"existing_reservation_id": existing_resv["reservation_id"]})],
                        applied_overrides=applied_overrides, mode_override_ignored=mode_override_ignored,
                        reference_price_source=reference_price_source,
                        reduce_only=reduce_only,
                    )
                    return self._finalize_and_commit(rc, elapsed_s, dry_run=False)

            # Verified reduce_only path: closing/de-risking orders reserve exit quota (kind="REDUCE_ONLY"),
            # enforce limit price-deviation & dedicated rate limit, and fail closed on unverifiable size!
            if reduce_only:
                checks = verify_reduce_only_order(ctx)
                would_block = any(not c.passed for c in checks)
                exit_resv: dict[str, Any] | None = None
                if not would_block:
                    allow, decision, outcome_type = True, "ALLOW", "PASS"
                    if not dry_run:
                        if cfg.enable_reservations:
                            ver_chk = next((c for c in checks if c.code == "REDUCE_ONLY_VERIFIED"), None)
                            det = ver_chk.details if ver_chk is not None else {}
                            exit_resv = self._reservations.reserve(
                                account_id=account_id,
                                strategy_id=strategy_id,
                                client_order_id=client_order_id,
                                request_fingerprint=request_fingerprint,
                                instrument_key=instrument.canonical_key,
                                symbol=instrument.symbol,
                                sector=sector,
                                side=side,
                                notional_base=float(det.get("reserved_exit_notional_base") or 0.0),
                                quantity=det.get("reserved_exit_qty"),
                                ttl_seconds=cfg.reservation_ttl_seconds,
                                kind="REDUCE_ONLY",
                                expire_confirmed_on_ttl=cfg.expire_confirmed_reservations_on_ttl,
                                now=now_dt,
                            )
                        self._account_state.record_order_attempt(
                            account_id,
                            strategy_id,
                            equity_base=equity_base,
                            utc_offset_hours=cfg.trading_day_utc_offset_hours,
                            rollover_hour=cfg.trading_day_rollover_hour,
                            reduce_only=True,
                            now=now_dt,
                        )
                elif mode == "shadow":
                    allow, decision, outcome_type = True, "SHADOW_ALLOW", "BUSINESS_REJECT"
                else:
                    allow, decision, outcome_type = False, "DENY", "BUSINESS_REJECT"
                elapsed_s = time.perf_counter() - t0
                rc = self._build_receipt(
                    req_id=req_id, now=now_dt, elapsed_s=elapsed_s, mode=mode, config_sha256=config_sha256,
                    account_id=account_id, strategy_id=strategy_id, client_order_id=client_order_id,
                    instrument=instrument, side=side, sector=sector, ccy=ccy,
                    allow=allow, would_block=would_block, decision=decision, outcome_type=outcome_type,
                    checks=checks, applied_overrides=applied_overrides, reservation=exit_resv,
                    mode_override_ignored=mode_override_ignored, request_positions_ignored=request_positions_ignored,
                    reference_price_source=reference_price_source, reduce_only=True,
                )
                return self._finalize_and_commit(rc, elapsed_s, dry_run=dry_run)

            # Execute pluggable rule pipeline
            checks = []
            for rule in self._rules:
                checks.extend(rule.evaluate(ctx))

            would_block = any(not c.passed for c in checks)
            reservation_rec: dict[str, Any] | None = None
            if not would_block:
                allow = True
                decision = "ALLOW"
                outcome_type = "PASS"
                if not dry_run:
                    if cfg.enable_reservations and loss_calc is not None:
                        reservation_rec = self._reservations.reserve(
                            account_id=account_id,
                            strategy_id=strategy_id,
                            client_order_id=client_order_id,
                            request_fingerprint=request_fingerprint,
                            instrument_key=instrument.canonical_key,
                            symbol=instrument.symbol,
                            sector=sector,
                            side=side,
                            notional_base=loss_calc.effective_notional_base,
                            quantity=qty,
                            ttl_seconds=cfg.reservation_ttl_seconds,
                            kind="ENTRY",
                            expire_confirmed_on_ttl=cfg.expire_confirmed_reservations_on_ttl,
                            now=now_dt,
                        )
                    self._account_state.record_order_attempt(
                        account_id,
                        strategy_id,
                        equity_base=equity_base,
                        utc_offset_hours=cfg.trading_day_utc_offset_hours,
                        rollover_hour=cfg.trading_day_rollover_hour,
                        now=now_dt,
                    )
            elif mode == "shadow":
                allow = True
                decision = "SHADOW_ALLOW"
                outcome_type = "BUSINESS_REJECT"
            else:
                allow = False
                decision = "DENY"
                outcome_type = "BUSINESS_REJECT"

            elapsed_s = time.perf_counter() - t0
            rc = self._build_receipt(
                req_id=req_id, now=now_dt, elapsed_s=elapsed_s, mode=mode, config_sha256=config_sha256,
                account_id=account_id, strategy_id=strategy_id, client_order_id=client_order_id,
                instrument=instrument, side=side, sector=sector, ccy=ccy,
                allow=allow, would_block=would_block, decision=decision, outcome_type=outcome_type,
                checks=checks, applied_overrides=applied_overrides, reservation=reservation_rec,
                mode_override_ignored=mode_override_ignored, request_positions_ignored=request_positions_ignored,
                reference_price_source=reference_price_source, reduce_only=False,
            )
            return self._finalize_and_commit(rc, elapsed_s, dry_run=dry_run)

    # --- Query & Prometheus Metrics ---

    def history(
        self,
        limit: int = 50,
        *,
        account_id: str | None = None,
        strategy_id: str | None = None,
    ) -> list[dict[str, Any]]:
        limit = max(1, min(500, int(limit)))
        with self._lock:
            if not self.audit_path.exists():
                return []
            try:
                lines = [ln for ln in self.audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            except Exception:
                return []
        acct_filter = sanitize_id(account_id, "") if account_id else ""
        strat_filter = sanitize_id(strategy_id, "") if strategy_id else ""
        out = []
        for raw in reversed(lines):
            try:
                rec = json.loads(raw)
            except Exception:
                continue
            if acct_filter and rec.get("account_id") != acct_filter:
                continue
            if strat_filter and rec.get("strategy_id") != strat_filter:
                continue
            out.append(rec)
            if len(out) >= limit:
                break
        return out

    def prometheus_metrics(self) -> str:
        cfg = self.active_config()
        uptime = time.monotonic() - self._started_monotonic
        lines = [
            "# HELP atlas_pre_trade_check_requests_total Total pre-trade risk gate evaluations.",
            "# TYPE atlas_pre_trade_check_requests_total counter",
        ]
        with self._lock:
            for (mode, dec, acct), cnt in sorted(self._req_counts.items()):
                lines.append(
                    f'atlas_pre_trade_check_requests_total{{mode="{mode}",decision="{dec}",account_id="{acct}"}} {cnt}'
                )
            lines.extend([
                "# HELP atlas_pre_trade_check_rejects_total Total business rule rejections.",
                "# TYPE atlas_pre_trade_check_rejects_total counter",
            ])
            for (reason, otype, acct), cnt in sorted(self._reject_counts.items()):
                lines.append(
                    f'atlas_pre_trade_check_rejects_total{{reason="{reason}",outcome_type="{otype}",account_id="{acct}"}} {cnt}'
                )
            lines.extend([
                "# HELP atlas_pre_trade_check_errors_total Total system fail-closed errors.",
                "# TYPE atlas_pre_trade_check_errors_total counter",
            ])
            for (code, acct), cnt in sorted(self._error_counts.items()):
                lines.append(
                    f'atlas_pre_trade_check_errors_total{{code="{code}",account_id="{acct}"}} {cnt}'
                )
            lines.extend([
                "# HELP atlas_pre_trade_check_latency_seconds Pre-trade risk gate evaluation latency in seconds.",
                "# TYPE atlas_pre_trade_check_latency_seconds histogram",
            ])
            for b in LATENCY_BUCKETS:
                lines.append(f'atlas_pre_trade_check_latency_seconds_bucket{{le="{b}"}} {self._latency_buckets[b]}')
            lines.append(f'atlas_pre_trade_check_latency_seconds_bucket{{le="+Inf"}} {self._latency_count}')
            lines.append(f"atlas_pre_trade_check_latency_seconds_sum {self._latency_sum:.6f}")
            lines.append(f"atlas_pre_trade_check_latency_seconds_count {self._latency_count}")
        ep = self.entry_pause_status()
        canary = self.cached_canary_status()
        canary_val = 1 if (canary is None or canary.get("status") == "PASS") else 0
        active_resvs_now = self.active_reservations()
        active_resv_cnt = len(active_resvs_now)
        overdue_conf_cnt = sum(
            1 for r in active_resvs_now if r.get("state") == "FILLED_PENDING_SNAPSHOT" and r.get("snapshot_overdue")
        )
        lines.extend([
            "# HELP atlas_gate_uptime_seconds Seconds since Atlas Pre-Trade Risk Gate started.",
            "# TYPE atlas_gate_uptime_seconds gauge",
            f"atlas_gate_uptime_seconds {uptime:.2f}",
            "# HELP atlas_gate_config_healthy 1 if risk gate configuration loaded cleanly, 0 if fail-closed.",
            "# TYPE atlas_gate_config_healthy gauge",
            f"atlas_gate_config_healthy {1 if cfg.config_error is None else 0}",
            "# HELP atlas_entry_pause_active 1 if holiday/thin-market entry pause switch is active, 0 otherwise.",
            "# TYPE atlas_entry_pause_active gauge",
            f"atlas_entry_pause_active {1 if ep.get('active') else 0}",
            "# HELP atlas_preflight_canary_ok 1 if latest read-only Pre-Flight Canary passed, 0 if degraded.",
            "# TYPE atlas_preflight_canary_ok gauge",
            f"atlas_preflight_canary_ok {canary_val}",
            "# HELP atlas_inflight_reservations_active Number of currently active in-flight order quota reservations.",
            "# TYPE atlas_inflight_reservations_active gauge",
            f"atlas_inflight_reservations_active {active_resv_cnt}",
            "# HELP atlas_gate_overdue_confirmed_reservations Confirmed fills still awaiting a broker snapshot past TTL.",
            "# TYPE atlas_gate_overdue_confirmed_reservations gauge",
            f"atlas_gate_overdue_confirmed_reservations {overdue_conf_cnt}",
        ])
        return "\n".join(lines) + "\n"
