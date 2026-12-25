"""Strict Fail-Closed GateConfig with authoritative FX/specs, trading-day rollover & anti-spoofing (v2.1)."""
from __future__ import annotations

from dataclasses import dataclass, field
import json
import pathlib
from typing import Any

from .models import VALID_MODES, canonical_sha256, normalize_symbol, to_finite_float

RULE_VERSION = "atlas-pretrade-v2.2"


@dataclass
class GateConfig:
    """Configuration for PreTradeRiskGate. Every security default is strict Fail-Closed.

    Zero hardcoded private ticker tables: sector grouping (`sector_map`), FX conversion
    (`fx_rates`), and futures contract specifications (`instrument_specs`) are 100%
    operator-configured or supplied by an authoritative broker context snapshot.
    """

    mode: str = "enforce"
    allow_request_mode_override: bool = False
    trust_request_positions: bool = False
    trust_request_equity: bool = False
    trust_request_reference_price: bool = False
    trust_request_fx_and_multiplier: bool = False
    require_risk_inputs: bool = True
    require_live_context: bool = True
    context_max_age_seconds: float = 60.0

    # Stop-width ceilings
    max_stop_distance_pct: float = 6.0
    asset_class_max_stop_pct: dict[str, float] = field(
        default_factory=lambda: {"crypto": 8.0, "equity": 6.0, "futures": 4.0, "forex": 2.0, "commodity": 5.0}
    )
    symbol_max_stop_pct: dict[str, float] = field(default_factory=dict)

    # Loss model, authoritative FX & instrument specifications
    base_ccy: str = "USD"
    max_loss_per_trade_pct: float = 1.0
    estimated_fee_bps: float = 10.0          # round-trip fee buffer in bps (10 bps = 0.10%)
    estimated_slippage_bps: float = 10.0     # stop-execution slippage buffer in bps
    gap_risk_multiplier: float = 1.0         # >= 1.0 multiplier on stop_pct (e.g., 1.25 for overnight gap risk)
    symbol_exchange_filters: dict[str, dict[str, float]] = field(default_factory=dict)
    fx_rates: dict[str, float] = field(default_factory=dict)  # quote_ccy -> account base_ccy multiplier
    instrument_specs: dict[str, dict[str, Any]] = field(default_factory=dict)  # key -> {contract_multiplier, quote_ccy, ...}

    # Exposure, reservation & sector caps
    max_open_positions: int = 5
    max_sector_positions: int = 2
    max_other_sector_positions: int = 2
    allow_addon_bypass_caps: bool = False
    max_total_leverage: float = 3.0
    fail_closed_on_unprotected: bool = True
    require_position_direction_when_mark_present: bool = True
    sector_map: dict[str, str] = field(default_factory=dict)
    reservation_ttl_seconds: float = 120.0   # must be >= context_max_age_seconds when live context enabled
    enable_reservations: bool = True
    expire_confirmed_reservations_on_ttl: bool = False  # False -> confirmed fills stay held until broker snapshot catches up or operator releases
    fsync_state: bool = True                 # durable fsync on reservation & account-risk state writes

    # Anti-fat-finger & anti-runaway AI agent guards
    max_price_deviation_pct: float = 3.0     # max |entry - reference_price| / reference_price (%); 0 disables
    require_reference_price: bool = True     # Fail-Closed if reference price missing when deviation guard enabled
    max_single_order_notional: float | None = None  # optional absolute cap in account base ccy
    max_single_order_equity_ratio: float = 1.5      # single order <= 1.5x equity
    max_orders_per_minute: int = 12          # per (account_id, strategy_id) sliding window; 0 disables
    max_reduce_orders_per_minute: int | None = None  # optional separate cap for reduce_only exits; None -> max_orders_per_minute

    # Account-level circuit breakers & trading-day calendar
    max_daily_loss_pct: float = 3.0          # latch daily halt once daily loss >= 3.0% (<=0 disables)
    max_drawdown_pct: float = 10.0           # latch drawdown halt once HWM drawdown >= 10.0% (<=0 disables)
    max_consecutive_losses: int = 5          # trigger timed cooldown (or latch if cooldown=0) after N losses
    consecutive_loss_cooldown_minutes: float = 60.0
    trading_day_utc_offset_hours: float = 0.0   # e.g. -5.0 (US EST), +8.0 (Asia/China)
    trading_day_rollover_hour: int = 0          # e.g. 21 for China futures night-session rollover

    # Macro / Earnings / News guards
    fomc_blackout_enabled: bool = True
    fomc_blackout_hours: float = 4.0
    earnings_guard_enabled: bool = True
    news_veto_enabled: bool = True
    news_freshness_hours: float = 24.0

    # Scoped overrides: base < accounts < strategies < symbols
    params_by: dict[str, dict[str, dict[str, Any]]] = field(default_factory=dict)
    config_error: str | None = None

    _OVERRIDE_ALLOWED_KEYS = frozenset((
        "mode",
        "allow_request_mode_override",
        "trust_request_positions",
        "trust_request_equity",
        "trust_request_reference_price",
        "trust_request_fx_and_multiplier",
        "require_risk_inputs",
        "require_live_context",
        "context_max_age_seconds",
        "max_stop_distance_pct",
        "asset_class_max_stop_pct",
        "symbol_max_stop_pct",
        "base_ccy",
        "max_loss_per_trade_pct",
        "estimated_fee_bps",
        "estimated_slippage_bps",
        "gap_risk_multiplier",
        "symbol_exchange_filters",
        "fx_rates",
        "instrument_specs",
        "max_open_positions",
        "max_sector_positions",
        "max_other_sector_positions",
        "allow_addon_bypass_caps",
        "max_total_leverage",
        "fail_closed_on_unprotected",
        "require_position_direction_when_mark_present",
        "sector_map",
        "reservation_ttl_seconds",
        "enable_reservations",
        "expire_confirmed_reservations_on_ttl",
        "fsync_state",
        "max_price_deviation_pct",
        "require_reference_price",
        "max_single_order_notional",
        "max_single_order_equity_ratio",
        "max_orders_per_minute",
        "max_reduce_orders_per_minute",
        "max_daily_loss_pct",
        "max_drawdown_pct",
        "max_consecutive_losses",
        "consecutive_loss_cooldown_minutes",
        "trading_day_utc_offset_hours",
        "trading_day_rollover_hour",
        "fomc_blackout_enabled",
        "fomc_blackout_hours",
        "earnings_guard_enabled",
        "news_veto_enabled",
        "news_freshness_hours",
    ))

    @classmethod
    def standalone_rules_only(cls, **overrides: Any) -> "GateConfig":
        """Explicit profile for offline / pure-math setups without macro/news feeds.

        Disables Macro/Earnings/News layers transparently (`DISABLED_BY_CONFIG`) while keeping
        sizing, loss model, FX/multiplier anti-spoofing, price deviation, reservations,
        circuit breakers, exposure & entry_pause strictly Fail-Closed.

        NOTE: `trust_request_reference_price` remains `False` by default so an untrusted caller
        cannot rubber-stamp a hallucinated `entry_price` with a forged `mark_price`. Either
        attach a `context_provider` supplying `status.reference_prices`, explicitly pass
        `trust_request_reference_price=True` (audited as `REQUEST_UNTRUSTED`), or explicitly
        set `max_price_deviation_pct=0` to disable fat-finger price checks.
        """
        base: dict[str, Any] = {
            "fomc_blackout_enabled": False,
            "earnings_guard_enabled": False,
            "news_veto_enabled": False,
            "require_live_context": False,
        }
        base.update(overrides)
        cfg = cls(**base)
        cfg.validate()
        return cfg

    def resolve_sector(self, lookup_keys: tuple[str, ...]) -> str:
        for k in lookup_keys:
            sec = self.sector_map.get(k)
            if sec:
                return sec
        return "other"

    def resolve_stop_ceiling(self, lookup_keys: tuple[str, ...], asset_class: str) -> float:
        for k in lookup_keys:
            if k in self.symbol_max_stop_pct:
                return float(self.symbol_max_stop_pct[k])
        if asset_class in self.asset_class_max_stop_pct:
            return float(self.asset_class_max_stop_pct[asset_class])
        return float(self.max_stop_distance_pct)

    def resolve_exchange_filter(self, lookup_keys: tuple[str, ...]) -> dict[str, float]:
        merged: dict[str, float] = {}
        for k in lookup_keys:
            spec = self.instrument_specs.get(k)
            if isinstance(spec, dict):
                for fk in ("min_notional", "step_size"):
                    if fk in spec and spec[fk] is not None:
                        merged[fk] = float(spec[fk])
                break
        for k in lookup_keys:
            if k in self.symbol_exchange_filters:
                for fk, fv in self.symbol_exchange_filters[k].items():
                    if fk in merged:
                        merged[fk] = max(merged[fk], float(fv))
                    else:
                        merged[fk] = float(fv)
                break
        return merged

    def resolve_instrument_spec(self, lookup_keys: tuple[str, ...]) -> dict[str, Any]:
        for k in lookup_keys:
            spec = self.instrument_specs.get(k)
            if isinstance(spec, dict):
                return dict(spec)
        return {}

    def resolve_fx_rate(self, quote_ccy: str, account_ccy: str, status_fx_rates: dict[str, Any] | None = None) -> float | None:
        q = str(quote_ccy or "").strip().upper()
        a = str(account_ccy or self.base_ccy or "USD").strip().upper()
        if not q or q == a:
            return 1.0
        for mapping in (status_fx_rates if isinstance(status_fx_rates, dict) else {}, self.fx_rates):
            for key in (f"{q}/{a}", f"{q}{a}", q):
                v = to_finite_float(mapping.get(key))
                if v is not None and v > 0:
                    return v
        return None

    def canonical_dict(self) -> dict[str, Any]:
        return {
            "rule_version": RULE_VERSION,
            "mode": self.mode,
            "allow_request_mode_override": self.allow_request_mode_override,
            "trust_request_positions": self.trust_request_positions,
            "trust_request_equity": self.trust_request_equity,
            "trust_request_reference_price": self.trust_request_reference_price,
            "trust_request_fx_and_multiplier": self.trust_request_fx_and_multiplier,
            "require_risk_inputs": self.require_risk_inputs,
            "require_live_context": self.require_live_context,
            "context_max_age_seconds": self.context_max_age_seconds,
            "max_stop_distance_pct": self.max_stop_distance_pct,
            "asset_class_max_stop_pct": dict(sorted(self.asset_class_max_stop_pct.items())),
            "symbol_max_stop_pct": dict(sorted(self.symbol_max_stop_pct.items())),
            "base_ccy": self.base_ccy,
            "max_loss_per_trade_pct": self.max_loss_per_trade_pct,
            "estimated_fee_bps": self.estimated_fee_bps,
            "estimated_slippage_bps": self.estimated_slippage_bps,
            "gap_risk_multiplier": self.gap_risk_multiplier,
            "symbol_exchange_filters": {
                k: dict(sorted(v.items())) for k, v in sorted(self.symbol_exchange_filters.items())
            },
            "fx_rates": dict(sorted(self.fx_rates.items())),
            "instrument_specs": {
                k: dict(sorted(v.items())) for k, v in sorted(self.instrument_specs.items())
            },
            "max_open_positions": self.max_open_positions,
            "max_sector_positions": self.max_sector_positions,
            "max_other_sector_positions": self.max_other_sector_positions,
            "allow_addon_bypass_caps": self.allow_addon_bypass_caps,
            "max_total_leverage": self.max_total_leverage,
            "fail_closed_on_unprotected": self.fail_closed_on_unprotected,
            "require_position_direction_when_mark_present": self.require_position_direction_when_mark_present,
            "sector_map": dict(sorted(self.sector_map.items())),
            "reservation_ttl_seconds": self.reservation_ttl_seconds,
            "enable_reservations": self.enable_reservations,
            "expire_confirmed_reservations_on_ttl": self.expire_confirmed_reservations_on_ttl,
            "fsync_state": self.fsync_state,
            "max_price_deviation_pct": self.max_price_deviation_pct,
            "require_reference_price": self.require_reference_price,
            "max_single_order_notional": self.max_single_order_notional,
            "max_single_order_equity_ratio": self.max_single_order_equity_ratio,
            "max_orders_per_minute": self.max_orders_per_minute,
            "max_reduce_orders_per_minute": self.max_reduce_orders_per_minute,
            "max_daily_loss_pct": self.max_daily_loss_pct,
            "max_drawdown_pct": self.max_drawdown_pct,
            "max_consecutive_losses": self.max_consecutive_losses,
            "consecutive_loss_cooldown_minutes": self.consecutive_loss_cooldown_minutes,
            "trading_day_utc_offset_hours": self.trading_day_utc_offset_hours,
            "trading_day_rollover_hour": self.trading_day_rollover_hour,
            "fomc_blackout_enabled": self.fomc_blackout_enabled,
            "fomc_blackout_hours": self.fomc_blackout_hours,
            "earnings_guard_enabled": self.earnings_guard_enabled,
            "news_veto_enabled": self.news_veto_enabled,
            "news_freshness_hours": self.news_freshness_hours,
        }

    def canonical_sha256(self) -> str:
        return canonical_sha256(self.canonical_dict())

    def validate(self) -> None:
        if self.mode not in VALID_MODES:
            raise ValueError(f"mode must be one of {sorted(VALID_MODES)}, got {self.mode!r}")
        if not isinstance(self.base_ccy, str) or not self.base_ccy.strip():
            raise ValueError("base_ccy must be a non-empty currency code")
        for attr in (
            "max_stop_distance_pct", "max_loss_per_trade_pct", "max_total_leverage",
            "news_freshness_hours", "reservation_ttl_seconds", "max_single_order_equity_ratio",
        ):
            val = to_finite_float(getattr(self, attr))
            if val is None or val <= 0:
                raise ValueError(f"{attr} must be a positive number")
        for attr in (
            "fomc_blackout_hours", "context_max_age_seconds", "estimated_fee_bps",
            "estimated_slippage_bps", "max_daily_loss_pct", "max_drawdown_pct",
            "consecutive_loss_cooldown_minutes", "max_price_deviation_pct",
        ):
            val = to_finite_float(getattr(self, attr))
            if val is None or val < 0:
                raise ValueError(f"{attr} must be >= 0")
        grm = to_finite_float(self.gap_risk_multiplier)
        if grm is None or grm < 1.0:
            raise ValueError("gap_risk_multiplier must be >= 1.0")
        tz_off = to_finite_float(self.trading_day_utc_offset_hours)
        if tz_off is None or tz_off < -12.0 or tz_off > 14.0:
            raise ValueError("trading_day_utc_offset_hours must be between -12 and +14")
        if (
            isinstance(self.trading_day_rollover_hour, bool)
            or not isinstance(self.trading_day_rollover_hour, int)
            or not (0 <= self.trading_day_rollover_hour <= 23)
        ):
            raise ValueError("trading_day_rollover_hour must be an int in 0..23")

        # Critical anti-TOCTOU invariant: reservation TTL must cover allowed broker snapshot lag!
        if (
            self.enable_reservations
            and self.require_live_context
            and self.context_max_age_seconds > 0
            and self.reservation_ttl_seconds < self.context_max_age_seconds
        ):
            raise ValueError(
                f"reservation_ttl_seconds ({self.reservation_ttl_seconds}) must be >= "
                f"context_max_age_seconds ({self.context_max_age_seconds}) when live context "
                "and reservations are both enabled to prevent stale-snapshot TOCTOU gaps"
            )

        if self.max_single_order_notional is not None:
            mn = to_finite_float(self.max_single_order_notional)
            if mn is None or mn <= 0:
                raise ValueError("max_single_order_notional must be positive when set")
        for attr in ("max_open_positions", "max_sector_positions", "max_other_sector_positions"):
            ival = getattr(self, attr)
            if isinstance(ival, bool) or not isinstance(ival, int) or ival < 1:
                raise ValueError(f"{attr} must be an int >= 1")
        for attr in ("max_orders_per_minute", "max_consecutive_losses"):
            ival = getattr(self, attr)
            if isinstance(ival, bool) or not isinstance(ival, int) or ival < 0:
                raise ValueError(f"{attr} must be an int >= 0")
        if self.max_reduce_orders_per_minute is not None:
            rval = self.max_reduce_orders_per_minute
            if isinstance(rval, bool) or not isinstance(rval, int) or rval < 0:
                raise ValueError("max_reduce_orders_per_minute must be an int >= 0 when set")
        for mapping_name in ("asset_class_max_stop_pct", "symbol_max_stop_pct", "fx_rates"):
            mapping = getattr(self, mapping_name)
            if not isinstance(mapping, dict):
                raise ValueError(f"{mapping_name} must be a dict")
            for k, v in mapping.items():
                nv = to_finite_float(v)
                if nv is None or nv <= 0:
                    raise ValueError(f"{mapping_name}[{k!r}] must be positive")
        if not isinstance(self.symbol_exchange_filters, dict):
            raise ValueError("symbol_exchange_filters must be a dict")
        for sk, fdict in self.symbol_exchange_filters.items():
            if not isinstance(fdict, dict):
                raise ValueError(f"symbol_exchange_filters[{sk!r}] must be a dict")
            for fk, fv in fdict.items():
                if fk not in ("min_notional", "step_size"):
                    raise ValueError(f"symbol_exchange_filters[{sk!r}] unknown key {fk!r}")
                nfv = to_finite_float(fv)
                if nfv is None or nfv <= 0:
                    raise ValueError(f"symbol_exchange_filters[{sk!r}][{fk!r}] must be positive")
        if not isinstance(self.instrument_specs, dict):
            raise ValueError("instrument_specs must be a dict")
        for sk, sdict in self.instrument_specs.items():
            if not isinstance(sdict, dict):
                raise ValueError(f"instrument_specs[{sk!r}] must be a dict")
            for fk, fv in sdict.items():
                if fk not in ("contract_multiplier", "quote_ccy", "min_notional", "step_size"):
                    raise ValueError(f"instrument_specs[{sk!r}] unknown key {fk!r}")
                if fk == "quote_ccy":
                    if not isinstance(fv, str) or not fv.strip():
                        raise ValueError(f"instrument_specs[{sk!r}].quote_ccy must be non-empty string")
                else:
                    nfv = to_finite_float(fv)
                    if nfv is None or nfv <= 0:
                        raise ValueError(f"instrument_specs[{sk!r}][{fk!r}] must be positive")
        if not isinstance(self.sector_map, dict):
            raise ValueError("sector_map must be a dict")
        for sk, sec_name in self.sector_map.items():
            if not isinstance(sec_name, str) or not sec_name.strip():
                raise ValueError(f"sector_map[{sk!r}] must be a non-empty string")
        if self.params_by:
            if not isinstance(self.params_by, dict):
                raise ValueError("params_by must be a dict")
            for scope, table in self.params_by.items():
                if scope not in ("accounts", "strategies", "symbols"):
                    raise ValueError(f"params_by scope must be accounts|strategies|symbols, got {scope!r}")
                if not isinstance(table, dict):
                    raise ValueError(f"params_by[{scope!r}] must be a dict")
                for target_key, patch in table.items():
                    if not isinstance(patch, dict):
                        raise ValueError(f"params_by[{scope!r}][{target_key!r}] must be a dict")
                    self._apply_patch_validate(patch)

    def _apply_patch_validate(self, patch: dict[str, Any]) -> "GateConfig":
        unknown = [k for k in patch.keys() if k not in self._OVERRIDE_ALLOWED_KEYS]
        if unknown:
            raise ValueError(f"Unknown override key(s): {', '.join(unknown)}")
        data = self.canonical_dict()
        data.pop("rule_version", None)
        for k, v in patch.items():
            if k in ("symbol_max_stop_pct", "asset_class_max_stop_pct", "sector_map", "fx_rates"):
                if not isinstance(v, dict):
                    raise ValueError(f"{k} override must be a dict")
                merged = dict(data[k])
                for mk, mv in v.items():
                    norm_k = str(mk).strip().lower() if k == "asset_class_max_stop_pct" else str(mk).strip().upper()
                    merged[norm_k] = str(mv).strip().lower() if k == "sector_map" else float(mv)
                data[k] = merged
            elif k in ("symbol_exchange_filters", "instrument_specs"):
                if not isinstance(v, dict):
                    raise ValueError(f"{k} override must be a dict")
                merged_f = {fk: dict(fv) for fk, fv in data[k].items()}
                for sk, fdict in v.items():
                    if not isinstance(fdict, dict):
                        raise ValueError(f"{k}[{sk!r}] must be a dict")
                    merged_f[str(sk).strip().upper()] = dict(fdict)
                data[k] = merged_f
            else:
                data[k] = v
        return GateConfig.from_dict(data)

    def resolve_for(self, account_id: str, strategy_id: str, lookup_keys: tuple[str, ...]) -> tuple["GateConfig", list[str]]:
        if not self.params_by:
            return self, []
        eff = self
        applied: list[str] = []
        try:
            acct_table = self.params_by.get("accounts") or {}
            if account_id in acct_table:
                eff = eff._apply_patch_validate(acct_table[account_id])
                applied.append(f"account:{account_id}")
            strat_table = self.params_by.get("strategies") or {}
            if strategy_id in strat_table:
                eff = eff._apply_patch_validate(strat_table[strategy_id])
                applied.append(f"strategy:{strategy_id}")
            sym_table = self.params_by.get("symbols") or {}
            norm_table = {str(k).strip().upper(): v for k, v in sym_table.items()}
            for lk in lookup_keys:
                if lk in norm_table:
                    eff = eff._apply_patch_validate(norm_table[lk])
                    applied.append(f"symbol:{lk}")
                    break
            return eff, applied
        except Exception as exc:
            return GateConfig(config_error=f"Invalid params_by override: {type(exc).__name__}: {exc}"), applied

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "GateConfig":
        if not isinstance(raw, dict):
            raise ValueError("configuration root must be a JSON object")
        allowed_top = cls._OVERRIDE_ALLOWED_KEYS | {"params_by", "custom_sectors"}
        unknown = [k for k in raw.keys() if k not in allowed_top]
        if unknown:
            raise ValueError(f"Unknown GateConfig key(s): {', '.join(unknown)}")

        def _norm_key(k: Any) -> str:
            s = str(k or "").strip().upper()
            return s if ":" in s else normalize_symbol(s)

        sym_stops = {_norm_key(k): float(v) for k, v in (raw.get("symbol_max_stop_pct") or {}).items() if _norm_key(k)}
        ac_stops_default = {"crypto": 8.0, "equity": 6.0, "futures": 4.0, "forex": 2.0, "commodity": 5.0}
        if "asset_class_max_stop_pct" in raw:
            raw_ac = raw["asset_class_max_stop_pct"]
            if not isinstance(raw_ac, dict):
                raise ValueError("asset_class_max_stop_pct must be a JSON object")
            ac_stops = {str(k).strip().lower(): float(v) for k, v in raw_ac.items()}
        else:
            ac_stops = ac_stops_default

        raw_flt = raw.get("symbol_exchange_filters") or {}
        if not isinstance(raw_flt, dict):
            raise ValueError("symbol_exchange_filters must be a JSON object")
        ex_filters: dict[str, dict[str, float]] = {}
        for sk, fdict in raw_flt.items():
            nk = _norm_key(sk)
            if nk:
                if not isinstance(fdict, dict):
                    raise ValueError(f"symbol_exchange_filters[{sk!r}] must be a JSON object")
                ex_filters[nk] = {str(fk): float(fv) for fk, fv in fdict.items()}

        raw_fx = raw.get("fx_rates") or {}
        if not isinstance(raw_fx, dict):
            raise ValueError("fx_rates must be a JSON object")
        fx_rates = {str(k).strip().upper(): float(v) for k, v in raw_fx.items() if str(k).strip()}

        raw_specs = raw.get("instrument_specs") or {}
        if not isinstance(raw_specs, dict):
            raise ValueError("instrument_specs must be a JSON object")
        instrument_specs: dict[str, dict[str, Any]] = {}
        for sk, sdict in raw_specs.items():
            nk = _norm_key(sk)
            if nk:
                if not isinstance(sdict, dict):
                    raise ValueError(f"instrument_specs[{sk!r}] must be a JSON object")
                cleaned: dict[str, Any] = {}
                for fk, fv in sdict.items():
                    cleaned[str(fk)] = str(fv).strip().upper() if fk == "quote_ccy" else float(fv)
                instrument_specs[nk] = cleaned

        raw_sec = raw.get("sector_map") if "sector_map" in raw else (raw.get("custom_sectors") or {})
        if not isinstance(raw_sec, dict):
            raise ValueError("sector_map must be a JSON object")
        sector_map = {_norm_key(k): str(v).strip().lower() for k, v in raw_sec.items() if _norm_key(k)}

        raw_params_by = raw.get("params_by") or {}
        if not isinstance(raw_params_by, dict):
            raise ValueError("params_by must be a JSON object")

        raw_max_single = raw.get("max_single_order_notional")
        raw_max_reduce_rpm = raw.get("max_reduce_orders_per_minute")
        cfg = cls(
            mode=str(raw.get("mode", "enforce")).strip().lower(),
            allow_request_mode_override=bool(raw.get("allow_request_mode_override", False)),
            trust_request_positions=bool(raw.get("trust_request_positions", False)),
            trust_request_equity=bool(raw.get("trust_request_equity", False)),
            trust_request_reference_price=bool(raw.get("trust_request_reference_price", False)),
            trust_request_fx_and_multiplier=bool(raw.get("trust_request_fx_and_multiplier", False)),
            require_risk_inputs=bool(raw.get("require_risk_inputs", True)),
            require_live_context=bool(raw.get("require_live_context", True)),
            context_max_age_seconds=float(raw.get("context_max_age_seconds", 60.0)),
            max_stop_distance_pct=float(raw.get("max_stop_distance_pct", 6.0)),
            asset_class_max_stop_pct=ac_stops,
            symbol_max_stop_pct=sym_stops,
            base_ccy=str(raw.get("base_ccy", "USD")).strip().upper()[:12] or "USD",
            max_loss_per_trade_pct=float(raw.get("max_loss_per_trade_pct", 1.0)),
            estimated_fee_bps=float(raw.get("estimated_fee_bps", 10.0)),
            estimated_slippage_bps=float(raw.get("estimated_slippage_bps", 10.0)),
            gap_risk_multiplier=float(raw.get("gap_risk_multiplier", 1.0)),
            symbol_exchange_filters=ex_filters,
            fx_rates=fx_rates,
            instrument_specs=instrument_specs,
            max_open_positions=int(raw.get("max_open_positions", 5)),
            max_sector_positions=int(raw.get("max_sector_positions", 2)),
            max_other_sector_positions=int(raw.get("max_other_sector_positions", 2)),
            allow_addon_bypass_caps=bool(raw.get("allow_addon_bypass_caps", False)),
            max_total_leverage=float(raw.get("max_total_leverage", 3.0)),
            fail_closed_on_unprotected=bool(raw.get("fail_closed_on_unprotected", True)),
            require_position_direction_when_mark_present=bool(
                raw.get("require_position_direction_when_mark_present", True)
            ),
            sector_map=sector_map,
            reservation_ttl_seconds=float(raw.get("reservation_ttl_seconds", 120.0)),
            enable_reservations=bool(raw.get("enable_reservations", True)),
            expire_confirmed_reservations_on_ttl=bool(raw.get("expire_confirmed_reservations_on_ttl", False)),
            fsync_state=bool(raw.get("fsync_state", True)),
            max_price_deviation_pct=float(raw.get("max_price_deviation_pct", 3.0)),
            require_reference_price=bool(raw.get("require_reference_price", True)),
            max_single_order_notional=float(raw_max_single) if raw_max_single is not None else None,
            max_single_order_equity_ratio=float(raw.get("max_single_order_equity_ratio", 1.5)),
            max_orders_per_minute=int(raw.get("max_orders_per_minute", 12)),
            max_reduce_orders_per_minute=int(raw_max_reduce_rpm) if raw_max_reduce_rpm is not None else None,
            max_daily_loss_pct=float(raw.get("max_daily_loss_pct", 3.0)),
            max_drawdown_pct=float(raw.get("max_drawdown_pct", 10.0)),
            max_consecutive_losses=int(raw.get("max_consecutive_losses", 5)),
            consecutive_loss_cooldown_minutes=float(raw.get("consecutive_loss_cooldown_minutes", 60.0)),
            trading_day_utc_offset_hours=float(raw.get("trading_day_utc_offset_hours", 0.0)),
            trading_day_rollover_hour=int(raw.get("trading_day_rollover_hour", 0)),
            fomc_blackout_enabled=bool(raw.get("fomc_blackout_enabled", True)),
            fomc_blackout_hours=float(raw.get("fomc_blackout_hours", 4.0)),
            earnings_guard_enabled=bool(raw.get("earnings_guard_enabled", True)),
            news_veto_enabled=bool(raw.get("news_veto_enabled", True)),
            news_freshness_hours=float(raw.get("news_freshness_hours", 24.0)),
            params_by=raw_params_by,
        )
        cfg.validate()
        return cfg

    @classmethod
    def from_file_fail_closed(cls, path: pathlib.Path | str) -> "GateConfig":
        p = pathlib.Path(path)
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
            return cls.from_dict(raw)
        except Exception as exc:
            return cls(config_error=f"Failed to load gate config {p.name}: {type(exc).__name__}: {exc}")
