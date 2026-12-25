"""Core domain models, instrument identity, and typed evaluation containers (v2.0)."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import math
import re
from typing import Any

VALID_ASSET_CLASSES = frozenset(("crypto", "equity", "futures", "forex", "commodity", "other"))
VALID_SIDES = frozenset(("LONG", "SHORT"))
VALID_MODES = frozenset(("enforce", "shadow"))


def parse_iso_utc(raw: Any) -> datetime | None:
    """Parse an ISO-8601 timestamp string into timezone-aware UTC datetime."""
    if not raw:
        return None
    txt = str(raw).strip()
    if not txt or txt.lower() == "null":
        return None
    try:
        dt = datetime.fromisoformat(txt.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def timestamp_age_seconds(raw: Any, now: datetime, *, max_future_skew_s: float = 60.0) -> float | None:
    """Return age in seconds; future-skewed timestamps (> max_future_skew_s) return +inf (fail-closed)."""
    dt = parse_iso_utc(raw)
    if dt is None:
        return None
    delta = (now - dt).total_seconds()
    if delta < -max_future_skew_s:
        return float("inf")
    return max(0.0, delta)


def to_finite_float(val: Any) -> float | None:
    """Convert non-bool numeric values to finite float; return None for bool/None/NaN/Inf/invalid."""
    if isinstance(val, bool) or val is None:
        return None
    try:
        v = float(val)
        return v if math.isfinite(v) else None
    except Exception:
        return None


def canonical_sha256(obj: Any) -> str:
    blob = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def sanitize_id(raw: Any, default: str = "default", *, max_len: int = 64) -> str:
    s = re.sub(r"[^A-Za-z0-9._:@-]", "", str(raw or "").strip())
    return s[:max_len] if s else default


def normalize_symbol(raw: Any, *, preserve_exchange_suffix: bool = True) -> str:
    """Normalize ticker while preserving exchange suffixes like `.SS`, `.SZ`, `.HK` to prevent collisions.

    Examples:
      - `"BTC/USDT:USDT"` -> `"BTC/USDT"` (or base `"BTC"` when quote-stripped for perp pairs)
      - `"600000.SS"`     -> `"600000.SS"` (never collides with `"600000.SZ"`)
      - `"600000.SZ"`     -> `"600000.SZ"`
      - `"EURUSD"`        -> `"EURUSD"`
      - `"MNQ"`           -> `"MNQ"`
    """
    s = str(raw or "").strip().upper()
    if not s:
        return ""
    # Strip perpetual settlement suffix like `:USDT` / `:USDC`
    s = s.split(":", 1)[0]
    if "/" in s:
        s = s.split("/", 1)[0]
    if not preserve_exchange_suffix:
        s = re.sub(r"\.(O|N|OQ|NY|US|HK|KS|SS|SZ)$", "", s)
    return s


@dataclass(frozen=True)
class InstrumentId:
    """Explicit instrument identity preventing cross-venue symbol collisions."""

    symbol: str
    venue: str = ""
    asset_class: str = "other"

    @classmethod
    def from_payload(cls, payload: dict[str, Any]) -> "InstrumentId":
        raw_sym = payload.get("symbol") or payload.get("pair") or ""
        sym = normalize_symbol(raw_sym, preserve_exchange_suffix=True)
        venue = sanitize_id(payload.get("venue") or payload.get("exchange"), "", max_len=32).upper()
        raw_ac = str(payload.get("asset_class") or "").strip().lower()
        asset_class = raw_ac if raw_ac in VALID_ASSET_CLASSES else "other"
        return cls(symbol=sym, venue=venue, asset_class=asset_class)

    @property
    def canonical_key(self) -> str:
        return f"{self.venue}:{self.symbol}" if self.venue else self.symbol

    def lookup_keys(self) -> tuple[str, ...]:
        """Ordered keys for config map lookups (most specific first)."""
        keys: list[str] = []
        if self.venue and self.symbol:
            keys.append(f"{self.venue}:{self.symbol}")
        if self.symbol:
            keys.append(self.symbol)
        return tuple(keys)


@dataclass(frozen=True)
class RiskCheck:
    """Single deterministic rule check output."""

    rule: str
    passed: bool
    code: str
    detail: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_check_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "passed": self.passed,
            "code": self.code,
            "detail": self.detail,
        }

    def to_violation_dict(self) -> dict[str, Any]:
        return {
            "policy": self.rule,
            "code": self.code,
            "reason": self.detail,
            "details": dict(self.details),
        }


@dataclass
class LossCalculation:
    """Computed post-rounding notional and worst-case loss projection."""

    raw_notional_quote: float
    effective_notional_quote: float
    effective_notional_base: float
    effective_qty: float | None
    rounding_amplification: float
    fx_rate: float
    contract_multiplier: float
    stop_pct: float | None
    effective_stop_pct: float | None
    projected_loss_pct: float | None
    min_notional_applied: float | None
    step_size_applied: float | None


@dataclass
class EvaluationContext:
    """Read-only snapshot assembled before running the pluggable Rule pipeline."""

    request_id: str
    now: datetime
    payload: dict[str, Any]
    account_id: str
    strategy_id: str
    client_order_id: str | None
    instrument: InstrumentId
    side: str
    sector: str
    ccy: str
    quote_ccy: str
    entry_price: float | None
    stop_price: float | None
    mark_price: float | None
    reference_price_source: str  # "AUTHORITATIVE_CONTEXT" | "REQUEST_UNTRUSTED" | "MISSING"
    reduce_only: bool
    quantity: float | None
    contract_multiplier: float
    fx_rate: float
    equity_base: float | None
    loss_calc: LossCalculation | None
    filter_error: str | None
    notional_mismatch_error: str | None
    fx_or_multiplier_error: tuple[str, str] | None
    config: Any  # GateConfig
    mode: str
    applied_overrides: list[str]
    has_context_provider: bool
    status: dict[str, Any]
    news: dict[str, Any]
    status_captured_at: datetime | None
    status_age_s: float | None
    news_age_s: float | None
    live_positions: list[dict[str, Any]] | None
    active_reservations: list[dict[str, Any]]
    entry_pause: dict[str, Any]
    account_risk_snapshot: dict[str, Any]
    recent_order_count_1m: int
    recent_reduce_order_count_1m: int = 0
    mode_override_ignored: bool = False
    request_positions_ignored: bool = False
    stop_pct: float | None = None
