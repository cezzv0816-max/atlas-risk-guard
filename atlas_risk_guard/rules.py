"""Pluggable deterministic pre-trade Rule protocol & 14 composable Fail-Closed Rule classes (v2.0).

Each rule implements:
    class Rule(Protocol):
        name: str
        def evaluate(self, ctx: EvaluationContext) -> list[RiskCheck]: ...

Rules are pure functions of `EvaluationContext` — independently unit-testable, orderable,
and extensible without modifying `gate.py`.
"""
from __future__ import annotations

import math
import re
from typing import Any, Protocol, runtime_checkable

from .entry_pause import REASON_ENTRY_PAUSE_ACTIVE
from .models import (
    EvaluationContext,
    RiskCheck,
    VALID_SIDES,
    normalize_symbol,
    parse_iso_utc,
    to_finite_float,
)

_EPS = 1e-9

# Word-boundary regex prevents substring false positives like "FEDEX" matching "FED"!
MACRO_KEYWORD_RE = re.compile(
    r"(?:\b(?:FOMC|CPI|NONFARM|NFP|FED|POWELL|PCE|BOJ|ECB)\b|利率决议|非农|通胀)",
    re.IGNORECASE,
)


@runtime_checkable
class Rule(Protocol):
    name: str

    def evaluate(self, ctx: EvaluationContext) -> list[RiskCheck]:
        ...


def position_notional_base(
    row: dict[str, Any],
    *,
    cfg: Any = None,
    status_fx_rates: dict[str, Any] | None = None,
    account_ccy: str = "USD",
) -> tuple[float, bool]:
    """Extract absolute notional in account base currency from a live position dict.

    Anti-spoofing: if authoritative FX rate exists for `row.quote_ccy`, a caller-supplied
    `row.fx_rate` can NEVER weaken (reduce) the effective FX multiplier.
    """
    req_fx = to_finite_float(row.get("fx_rate"))
    row_qccy = str(row.get("quote_ccy") or row.get("ccy") or account_ccy).strip().upper()
    auth_fx = cfg.resolve_fx_rate(row_qccy, account_ccy, status_fx_rates) if cfg is not None else None
    if auth_fx is not None and auth_fx > 0:
        if req_fx is not None and req_fx > 0:
            eff_fx = max(auth_fx, req_fx)
        else:
            eff_fx = auth_fx
    else:
        eff_fx = req_fx if (req_fx is not None and req_fx > 0) else 1.0
    for key in ("notional_base", "net_notional", "notional", "notional_usdt"):
        v = to_finite_float(row.get(key))
        if v is not None:
            return abs(v) * (1.0 if key == "notional_base" else eff_fx), True
    qty = None
    for qk in ("signed_quantity", "quantity", "amount", "qty", "size"):
        qv = to_finite_float(row.get(qk))
        if qv is not None:
            qty = abs(qv)
            break
    px = None
    for pk in ("mark_price", "entry_price", "price", "open_rate"):
        pv = to_finite_float(row.get(pk))
        if pv is not None and pv > 0:
            px = pv
            break
    mult = to_finite_float(row.get("contract_multiplier"))
    eff_mult = mult if (mult is not None and mult > 0) else 1.0
    if qty is not None and px is not None:
        return qty * eff_mult * px * eff_fx, True
    return 0.0, False


def check_open_position_stop(
    row: dict[str, Any],
    *,
    require_direction_when_mark_present: bool = True,
) -> tuple[bool, str]:
    """Validate an open position carries a positive, directionally valid exchange stop-loss."""
    sp = to_finite_float(row.get("exchange_stop_price"))
    if sp is None or sp <= 0:
        return False, "missing_or_non_positive_stop"

    raw_dir = str(row.get("direction") or row.get("side") or "").strip().upper()
    direction = "LONG" if raw_dir in ("LONG", "BUY") else ("SHORT" if raw_dir in ("SHORT", "SELL") else "")
    if not direction:
        sq = to_finite_float(row.get("signed_quantity"))
        if sq is not None and sq > 0:
            direction = "LONG"
        elif sq is not None and sq < 0:
            direction = "SHORT"

    mark = to_finite_float(row.get("mark_price"))
    if mark is not None and mark > 0:
        if not direction:
            if require_direction_when_mark_present:
                return False, "missing_direction_for_mark_stop_check"
            return True, "ok"
        if direction == "LONG" and sp >= mark:
            return False, f"long_stop_invalid({sp}>={mark})"
        if direction == "SHORT" and sp <= mark:
            return False, f"short_stop_invalid({sp}<={mark})"
    return True, "ok"


def _row_direction(row: dict[str, Any]) -> str:
    raw_dir = str(row.get("direction") or row.get("side") or "").strip().upper()
    if raw_dir in ("LONG", "BUY"):
        return "LONG"
    if raw_dir in ("SHORT", "SELL"):
        return "SHORT"
    sq = to_finite_float(row.get("signed_quantity"))
    if sq is not None and sq > 0:
        return "LONG"
    if sq is not None and sq < 0:
        return "SHORT"
    return ""


def verify_reduce_only_order(ctx: EvaluationContext) -> list[RiskCheck]:
    """Verify a `reduce_only=True` order genuinely reduces an existing opposite-side open position.

    Hardened invariants (v2.2):
      - Aggregates & deducts all active/confirmed in-flight `kind="REDUCE_ONLY"` reservations so
        sequential or concurrent exits can NEVER over-close and flip exposure.
      - Enforces mandatory size verification (at least one of quantity or notional MUST be
        verifiable against the open position; otherwise `REDUCE_ONLY_SIZE_UNVERIFIABLE_FAIL_CLOSED`).
      - Enforces `PriceDeviationRule` on limit exit orders (`entry_price > 0`) to stop fat-finger exits.
      - Enforces a dedicated sliding-window rate limit (`max_reduce_orders_per_minute` / `max_orders_per_minute`)
        to stop runaway AI exit loops without letting entry rate limits trap legitimate exits.
    """
    cfg = ctx.config
    checks: list[RiskCheck] = []
    checks.extend(InputSchemaRule().evaluate(ctx))
    if any(not c.passed for c in checks):
        return checks

    # Limit exit fat-finger check (skipped only for pure market exits where entry_price is omitted)
    if ctx.entry_price is not None and ctx.entry_price > 0:
        checks.extend(PriceDeviationRule().evaluate(ctx))

    # Dedicated reduce-only sliding-window rate limit (entry rate-limit trips never trap exits)
    eff_reduce_limit = (
        cfg.max_reduce_orders_per_minute
        if cfg.max_reduce_orders_per_minute is not None
        else cfg.max_orders_per_minute
    )
    if eff_reduce_limit > 0:
        if ctx.recent_reduce_order_count_1m >= eff_reduce_limit:
            checks.append(RiskCheck(
                "REDUCE_ONLY_RATE_LIMIT", False, "REDUCE_ONLY_RATE_LIMIT_EXCEEDED",
                f"reduce_only order rate {ctx.recent_reduce_order_count_1m}/min >= limit {eff_reduce_limit}/min",
                {"recent_reduce_orders_1m": ctx.recent_reduce_order_count_1m, "limit_per_min": eff_reduce_limit},
            ))
        else:
            checks.append(RiskCheck(
                "REDUCE_ONLY_RATE_LIMIT", True, "OK",
                f"{ctx.recent_reduce_order_count_1m}/{eff_reduce_limit} reduce_only orders in last 60s",
            ))

    # Check status freshness if live context is attached
    if ctx.has_context_provider and cfg.require_live_context and cfg.context_max_age_seconds > 0:
        if ctx.status_age_s is None:
            checks.append(RiskCheck(
                "REDUCE_ONLY_VERIFY", False, "ACCOUNT_CONTEXT_TIMESTAMP_MISSING_FAIL_CLOSED",
                "Fail-Closed: authoritative status timestamp missing for reduce_only verification",
            ))
            return checks
        if ctx.status_age_s > cfg.context_max_age_seconds:
            checks.append(RiskCheck(
                "REDUCE_ONLY_VERIFY", False, "ACCOUNT_CONTEXT_STALE_FAIL_CLOSED",
                "Fail-Closed: authoritative status snapshot stale for reduce_only verification",
            ))
            return checks

    if ctx.live_positions is None:
        checks.append(RiskCheck(
            "REDUCE_ONLY_VERIFY", False, "REDUCE_ONLY_POSITION_STATE_MISSING_FAIL_CLOSED",
            "Fail-Closed: open_positions state required to verify reduce_only order",
        ))
        return checks

    lookup_set = set(ctx.instrument.lookup_keys())
    required_open_dir = "SHORT" if ctx.side == "LONG" else "LONG"
    status_fx = ctx.status.get("fx_rates") if isinstance(ctx.status, dict) else None
    open_opp_notional = 0.0
    open_opp_qty = 0.0
    has_opp_qty = True
    matched_count = 0

    for row in ctx.live_positions:
        row_keys = set(_row_instrument_keys(row))
        if not (row_keys & lookup_set):
            continue
        rdir = _row_direction(row)
        if not rdir:
            checks.append(RiskCheck(
                "REDUCE_ONLY_VERIFY", False, "REDUCE_ONLY_POSITION_DIRECTION_UNKNOWN",
                f"Fail-Closed: open position for {ctx.instrument.canonical_key} missing direction/signed_quantity",
            ))
            return checks
        if rdir != required_open_dir:
            continue
        matched_count += 1
        pn, ok_n = position_notional_base(row, cfg=cfg, status_fx_rates=status_fx, account_ccy=ctx.ccy)
        if ok_n:
            open_opp_notional += pn
        sq = to_finite_float(row.get("signed_quantity") if row.get("signed_quantity") is not None else row.get("quantity"))
        if sq is not None and abs(sq) > 0:
            open_opp_qty += abs(sq)
        else:
            has_opp_qty = False

    if matched_count == 0:
        checks.append(RiskCheck(
            "REDUCE_ONLY_VERIFY", False, "REDUCE_ONLY_NO_MATCHING_POSITION",
            f"Fail-Closed: no open {required_open_dir} position found for {ctx.instrument.canonical_key} to reduce",
            {"instrument": ctx.instrument.canonical_key, "order_side": ctx.side, "required_open_direction": required_open_dir},
        ))
        return checks

    # Determine unit notional in base currency to reconcile mixed quantity-only vs notional-only exit orders
    unit_notional_base: float | None = None
    if has_opp_qty and open_opp_qty > 0 and open_opp_notional > 0:
        unit_notional_base = open_opp_notional / open_opp_qty
    elif ctx.mark_price is not None and ctx.mark_price > 0:
        unit_notional_base = ctx.mark_price * ctx.contract_multiplier * ctx.fx_rate
    elif ctx.entry_price is not None and ctx.entry_price > 0:
        unit_notional_base = ctx.entry_price * ctx.contract_multiplier * ctx.fx_rate

    # Deduct all active/confirmed in-flight REDUCE_ONLY reservations for this instrument & closing side
    inflight_exit_qty = 0.0
    inflight_exit_notional = 0.0
    for r in ctx.active_reservations:
        if str(r.get("kind") or "ENTRY") != "REDUCE_ONLY":
            continue
        if r.get("side") != ctx.side:
            continue
        r_keys = {str(r.get("instrument_key") or ""), str(r.get("symbol") or "")}
        if not (r_keys & lookup_set):
            continue
        r_not = abs(float(r.get("notional_base") or 0.0))
        r_qty = to_finite_float(r.get("quantity"))
        if r_not > 0:
            inflight_exit_notional += r_not
        elif r_qty is not None and r_qty > 0 and unit_notional_base is not None:
            inflight_exit_notional += abs(r_qty) * unit_notional_base
        if r_qty is not None and r_qty > 0:
            inflight_exit_qty += abs(r_qty)
        elif r_not > 0 and unit_notional_base is not None and unit_notional_base > 0:
            inflight_exit_qty += r_not / unit_notional_base

    rem_qty = max(0.0, open_opp_qty - inflight_exit_qty)
    rem_notional = max(0.0, open_opp_notional - inflight_exit_notional)

    order_notional = ctx.loss_calc.effective_notional_base if ctx.loss_calc is not None else None
    order_qty = abs(ctx.quantity) if (ctx.quantity is not None and ctx.quantity > 0) else None
    if (order_notional is None or order_notional <= 0) and order_qty is None:
        checks.append(RiskCheck(
            "REDUCE_ONLY_VERIFY", False, "REDUCE_ONLY_SIZE_MISSING_FAIL_CLOSED",
            "Fail-Closed: positive notional or quantity required to verify reduce_only size does not flip exposure",
        ))
        return checks

    # Mandatory size verification: at least one of qty or notional MUST be verified against remaining open size!
    size_verified = False
    if order_qty is not None and has_opp_qty and open_opp_qty > 0:
        size_verified = True
        if order_qty > rem_qty + max(1e-9, open_opp_qty * 1e-6):
            checks.append(RiskCheck(
                "REDUCE_ONLY_VERIFY", False, "REDUCE_ONLY_EXCEEDS_OPEN_POSITION",
                f"Fail-Closed: reduce_only quantity {order_qty} exceeds remaining closable "
                f"{required_open_dir} quantity {rem_qty:.6f} (open={open_opp_qty}, inflight_exit={inflight_exit_qty:.6f})",
                {"order_qty": order_qty, "open_qty": open_opp_qty, "inflight_exit_qty": round(inflight_exit_qty, 8), "remaining_qty": round(rem_qty, 8)},
            ))
            return checks
    if order_notional is not None and order_notional > 0 and open_opp_notional > 0:
        size_verified = True
        if order_notional > rem_notional + max(1e-9, open_opp_notional * 1e-6):
            checks.append(RiskCheck(
                "REDUCE_ONLY_VERIFY", False, "REDUCE_ONLY_EXCEEDS_OPEN_POSITION",
                f"Fail-Closed: reduce_only notional {order_notional:.2f} exceeds remaining closable "
                f"{required_open_dir} notional {rem_notional:.2f} (open={open_opp_notional:.2f}, inflight_exit={inflight_exit_notional:.2f})",
                {
                    "order_notional_base": round(order_notional, 4),
                    "open_notional_base": round(open_opp_notional, 4),
                    "inflight_exit_notional_base": round(inflight_exit_notional, 4),
                    "remaining_notional_base": round(rem_notional, 4),
                },
            ))
            return checks

    if not size_verified:
        checks.append(RiskCheck(
            "REDUCE_ONLY_VERIFY", False, "REDUCE_ONLY_SIZE_UNVERIFIABLE_FAIL_CLOSED",
            "Fail-Closed: cannot verify reduce_only size against open position (missing matching quantity or notional/entry_price)",
            {"order_qty": order_qty, "order_notional_base": order_notional, "has_open_qty": has_opp_qty, "open_notional_base": round(open_opp_notional, 4)},
        ))
        return checks

    resv_qty = order_qty if order_qty is not None else (
        (order_notional / unit_notional_base) if (order_notional and unit_notional_base and unit_notional_base > 0) else None
    )
    resv_notional = order_notional if (order_notional and order_notional > 0) else (
        (order_qty * unit_notional_base) if (order_qty and unit_notional_base and unit_notional_base > 0) else 0.0
    )

    checks.append(RiskCheck(
        "REDUCE_ONLY_VERIFY", True, "REDUCE_ONLY_VERIFIED",
        f"verified closing/de-risking order against {required_open_dir} {ctx.instrument.canonical_key} "
        f"(entry-only caps, entry_pause & circuit breakers bypassed; exit quota reserved)",
        {
            "matched_positions": matched_count,
            "open_notional_base": round(open_opp_notional, 4),
            "inflight_exit_notional_base": round(inflight_exit_notional, 4),
            "reserved_exit_qty": round(resv_qty, 8) if resv_qty is not None else None,
            "reserved_exit_notional_base": round(resv_notional, 6),
        },
    ))
    return checks


def _row_instrument_keys(row: dict[str, Any]) -> tuple[str, ...]:
    sym = normalize_symbol(row.get("pair") or row.get("symbol"), preserve_exchange_suffix=True)
    venue = str(row.get("venue") or row.get("exchange") or "").strip().upper()
    keys: list[str] = []
    if venue and sym:
        keys.append(f"{venue}:{sym}")
    if sym:
        keys.append(sym)
    return tuple(keys)


class InputSchemaRule:
    name = "INPUT_SCHEMA"

    def evaluate(self, ctx: EvaluationContext) -> list[RiskCheck]:
        if not ctx.instrument.symbol or ctx.side not in VALID_SIDES:
            return [RiskCheck(
                self.name, False, "INVALID_SYMBOL_OR_SIDE",
                "symbol and side (LONG/SHORT) are required",
                {"symbol": ctx.instrument.symbol, "side": ctx.side},
            )]
        if ctx.filter_error:
            return [RiskCheck(
                self.name, False, "INVALID_EXCHANGE_FILTER",
                ctx.filter_error,
                {"min_notional": ctx.payload.get("min_notional"), "step_size": ctx.payload.get("step_size")},
            )]
        if ctx.fx_or_multiplier_error:
            err_code, err_msg = ctx.fx_or_multiplier_error
            return [RiskCheck(
                self.name, False, err_code, err_msg,
                {
                    "quote_ccy": ctx.quote_ccy,
                    "ccy": ctx.ccy,
                    "fx_rate": ctx.payload.get("fx_rate"),
                    "contract_multiplier": ctx.payload.get("contract_multiplier"),
                },
            )]
        if ctx.notional_mismatch_error:
            return [RiskCheck(
                self.name, False, "NOTIONAL_MULTIPLIER_MISMATCH",
                ctx.notional_mismatch_error,
                {
                    "quantity": ctx.quantity,
                    "contract_multiplier": ctx.contract_multiplier,
                    "entry_price": ctx.entry_price,
                },
            )]
        return [RiskCheck(
            self.name, True, "OK",
            f"{ctx.instrument.canonical_key} {ctx.side} (asset_class={ctx.instrument.asset_class}, sector={ctx.sector})",
        )]


class StopLossRule:
    name = "STOP_LOSS_REQUIRED"

    def evaluate(self, ctx: EvaluationContext) -> list[RiskCheck]:
        e, s = ctx.entry_price, ctx.stop_price
        if e is None or e <= 0 or s is None or s <= 0:
            return [RiskCheck(
                self.name, False, "STOP_PRICE_MISSING",
                "Fail-Closed: positive entry_price and stop_price required",
                {"entry_price": e, "stop_price": s},
            )]
        if ctx.side == "LONG" and s >= e:
            return [RiskCheck(
                self.name, False, "STOP_DIRECTION_INVALID",
                f"LONG requires stop ({s}) < entry ({e})",
                {"side": ctx.side, "entry_price": e, "stop_price": s},
            )]
        if ctx.side == "SHORT" and s <= e:
            return [RiskCheck(
                self.name, False, "STOP_DIRECTION_INVALID",
                f"SHORT requires stop ({s}) > entry ({e})",
                {"side": ctx.side, "entry_price": e, "stop_price": s},
            )]
        return [RiskCheck(self.name, True, "OK", f"stop distance {ctx.stop_pct:.2f}%")]


class StopWidthCeilingRule:
    name = "MAX_STOP_DISTANCE"

    def evaluate(self, ctx: EvaluationContext) -> list[RiskCheck]:
        if ctx.stop_pct is None:
            return []
        cap = ctx.config.resolve_stop_ceiling(ctx.instrument.lookup_keys(), ctx.instrument.asset_class)
        if ctx.stop_pct > cap + _EPS:
            return [RiskCheck(
                self.name, False, "FINAL_STOP_DISTANCE_INVALID",
                f"stop width {ctx.stop_pct:.2f}% exceeds {cap:.2f}% ceiling ({ctx.instrument.asset_class})",
                {"stop_pct": round(ctx.stop_pct, 4), "max_stop_pct": cap, "asset_class": ctx.instrument.asset_class},
            )]
        return [RiskCheck(self.name, True, "OK", f"{ctx.stop_pct:.2f}% <= {cap:.2f}%")]


class PriceDeviationRule:
    """Anti-fat-finger guard: blocks orders whose entry_price deviates wildly from authoritative mark_price."""

    name = "PRICE_DEVIATION_GUARD"

    def evaluate(self, ctx: EvaluationContext) -> list[RiskCheck]:
        cfg = ctx.config
        if cfg.max_price_deviation_pct <= 0:
            return [RiskCheck(self.name, True, "DISABLED_BY_CONFIG", "max_price_deviation_pct=0")]
        if ctx.entry_price is None or ctx.entry_price <= 0:
            return []

        ref = ctx.mark_price
        src = ctx.reference_price_source
        if src == "MISSING" or ref is None or ref <= 0:
            if cfg.require_reference_price:
                return [RiskCheck(
                    self.name, False, "REFERENCE_PRICE_MISSING_FAIL_CLOSED",
                    "Fail-Closed: positive authoritative reference_price/mark_price required when price deviation guard is enabled",
                    {"reference_price_source": "MISSING", "max_price_deviation_pct": cfg.max_price_deviation_pct},
                )]
            return [RiskCheck(self.name, True, "SKIPPED_OPTIONAL_REF_PRICE", "reference_price not supplied")]

        if src == "REQUEST_UNTRUSTED" and not cfg.trust_request_reference_price:
            return [RiskCheck(
                self.name, False, "REFERENCE_PRICE_UNTRUSTED_FAIL_CLOSED",
                "Fail-Closed: caller-supplied mark_price rejected in enforce mode; supply authoritative status.reference_prices or explicitly opt in with trust_request_reference_price=True",
                {"reference_price_source": "REQUEST_UNTRUSTED", "mark_price": ref},
            )]

        dev_pct = abs(ctx.entry_price - ref) / ref * 100.0
        det = {
            "entry_price": ctx.entry_price,
            "mark_price": ref,
            "reference_price_source": src,
            "deviation_pct": round(dev_pct, 4),
            "limit_pct": cfg.max_price_deviation_pct,
        }
        if dev_pct > cfg.max_price_deviation_pct + _EPS:
            return [RiskCheck(
                self.name, False, "PRICE_DEVIATION_EXCEEDS_LIMIT",
                f"entry {ctx.entry_price} deviates {dev_pct:.2f}% from mark {ref} (> {cfg.max_price_deviation_pct:.2f}%)",
                det,
            )]
        if src == "REQUEST_UNTRUSTED":
            return [RiskCheck(
                self.name, True, "OK_UNTRUSTED_REFERENCE",
                f"deviation {dev_pct:.2f}% <= {cfg.max_price_deviation_pct:.2f}% [UNTRUSTED_REFERENCE]",
                det,
            )]
        return [RiskCheck(self.name, True, "OK", f"deviation {dev_pct:.2f}% <= {cfg.max_price_deviation_pct:.2f}%", det)]


class MaxOrderNotionalRule:
    """Anti-fat-finger guard: enforces absolute & equity-relative single-order notional caps."""

    name = "MAX_SINGLE_ORDER_NOTIONAL"

    def evaluate(self, ctx: EvaluationContext) -> list[RiskCheck]:
        cfg = ctx.config
        lc = ctx.loss_calc
        if lc is None or lc.effective_notional_base <= 0:
            return []
        not_base = lc.effective_notional_base
        if cfg.max_single_order_notional is not None and not_base > cfg.max_single_order_notional + _EPS:
            return [RiskCheck(
                self.name, False, "SINGLE_ORDER_NOTIONAL_EXCEEDS_CAP",
                f"order notional {not_base:.2f} {ctx.ccy} > max_single_order_notional {cfg.max_single_order_notional:.2f}",
                {"effective_notional_base": round(not_base, 4), "limit": cfg.max_single_order_notional, "ccy": ctx.ccy},
            )]
        if ctx.equity_base is not None and ctx.equity_base > 0:
            ratio = not_base / ctx.equity_base
            if ratio > cfg.max_single_order_equity_ratio + _EPS:
                return [RiskCheck(
                    self.name, False, "SINGLE_ORDER_EQUITY_RATIO_EXCEEDS_CAP",
                    f"single order {ratio:.2f}x equity > limit {cfg.max_single_order_equity_ratio:.2f}x",
                    {"order_equity_ratio": round(ratio, 4), "limit_ratio": cfg.max_single_order_equity_ratio},
                )]
        return [RiskCheck(self.name, True, "OK", f"single order notional {not_base:.2f} {ctx.ccy} within cap")]


class OrderRateLimitRule:
    """Anti-runaway AI agent guard: enforces per-(account, strategy) orders/minute sliding window."""

    name = "ORDER_RATE_LIMIT"

    def evaluate(self, ctx: EvaluationContext) -> list[RiskCheck]:
        limit = ctx.config.max_orders_per_minute
        if limit <= 0:
            return [RiskCheck(self.name, True, "DISABLED_BY_CONFIG", "max_orders_per_minute=0")]
        if ctx.recent_order_count_1m >= limit:
            return [RiskCheck(
                self.name, False, "ORDER_RATE_LIMIT_EXCEEDED",
                f"order rate {ctx.recent_order_count_1m}/min >= limit {limit}/min ({ctx.account_id}:{ctx.strategy_id})",
                {"recent_orders_1m": ctx.recent_order_count_1m, "limit_per_min": limit},
            )]
        return [RiskCheck(self.name, True, "OK", f"{ctx.recent_order_count_1m}/{limit} orders in last 60s")]


class AccountCircuitBreakerRule:
    """Account-level halt rules: latched daily loss %, latched HWM drawdown %, auto-recovering cooldown."""

    name = "ACCOUNT_CIRCUIT_BREAKER"

    def evaluate(self, ctx: EvaluationContext) -> list[RiskCheck]:
        cfg = ctx.config
        snap = ctx.account_risk_snapshot
        out: list[RiskCheck] = []

        daily_loss = float(snap.get("daily_loss_pct") or 0.0)
        daily_latched = bool(snap.get("daily_loss_halted", False))
        if cfg.max_daily_loss_pct > 0 and (daily_latched or daily_loss >= cfg.max_daily_loss_pct - _EPS):
            latch_note = " [LATCHED for trading day]" if daily_latched else ""
            out.append(RiskCheck(
                "DAILY_LOSS_CAP", False, "DAILY_LOSS_LIMIT_EXCEEDED",
                f"daily loss {daily_loss:.2f}% >= max_daily_loss_pct {cfg.max_daily_loss_pct:.2f}%{latch_note}",
                {
                    "daily_loss_pct": daily_loss,
                    "limit_pct": cfg.max_daily_loss_pct,
                    "daily_loss_halted": daily_latched,
                    "trading_day": snap.get("trading_day"),
                },
            ))
        else:
            out.append(RiskCheck(
                "DAILY_LOSS_CAP", True, "OK" if cfg.max_daily_loss_pct > 0 else "DISABLED_BY_CONFIG",
                f"daily loss {daily_loss:.2f}% / {cfg.max_daily_loss_pct:.2f}%",
            ))

        dd = float(snap.get("drawdown_pct") or 0.0)
        dd_latched = bool(snap.get("drawdown_halted", False))
        if cfg.max_drawdown_pct > 0 and (dd_latched or dd >= cfg.max_drawdown_pct - _EPS):
            latch_note = " [LATCHED until operator atlas-account-reset]" if dd_latched else ""
            out.append(RiskCheck(
                "MAX_DRAWDOWN_HALT", False, "MAX_DRAWDOWN_HALT_ACTIVE",
                f"account drawdown {dd:.2f}% >= max_drawdown_pct {cfg.max_drawdown_pct:.2f}%{latch_note}",
                {
                    "drawdown_pct": dd,
                    "limit_pct": cfg.max_drawdown_pct,
                    "drawdown_halted": dd_latched,
                    "hwm_equity": snap.get("high_water_mark_equity"),
                },
            ))
        else:
            out.append(RiskCheck(
                "MAX_DRAWDOWN_HALT", True, "OK" if cfg.max_drawdown_pct > 0 else "DISABLED_BY_CONFIG",
                f"drawdown {dd:.2f}% / {cfg.max_drawdown_pct:.2f}%",
            ))

        consec = int(snap.get("consecutive_losses") or 0)
        cd_active = bool(snap.get("cooldown_active", False))
        consec_latched = bool(snap.get("consecutive_loss_halted", False))
        zero_cd_tripped = cfg.consecutive_loss_cooldown_minutes <= 0 and consec >= cfg.max_consecutive_losses
        if cfg.max_consecutive_losses > 0 and (cd_active or consec_latched or zero_cd_tripped):
            out.append(RiskCheck(
                "CONSECUTIVE_LOSS_COOLDOWN", False, "CONSECUTIVE_LOSS_COOLDOWN_ACTIVE",
                f"consecutive losses {consec} >= limit {cfg.max_consecutive_losses} (until {snap.get('cooldown_until') or 'operator reset'})",
                {
                    "consecutive_losses": consec,
                    "limit": cfg.max_consecutive_losses,
                    "cooldown_active": cd_active,
                    "consecutive_loss_halted": consec_latched,
                    "cooldown_until": snap.get("cooldown_until"),
                },
            ))
        else:
            out.append(RiskCheck(
                "CONSECUTIVE_LOSS_COOLDOWN", True, "OK" if cfg.max_consecutive_losses > 0 else "DISABLED_BY_CONFIG",
                f"streak {consec} / {cfg.max_consecutive_losses}",
            ))
        return out


class SingleTradeRiskBudgetRule:
    """Enforces exact post-rounding + fee/slippage/gap + FX single-trade loss budget %."""

    name = "MAX_LOSS_PER_TRADE"

    def evaluate(self, ctx: EvaluationContext) -> list[RiskCheck]:
        cfg = ctx.config
        lc = ctx.loss_calc
        if lc is not None and lc.projected_loss_pct is not None and ctx.equity_base and ctx.equity_base > 0:
            det = {
                "projected_loss_pct": round(lc.projected_loss_pct, 4),
                "limit_pct": cfg.max_loss_per_trade_pct,
                "raw_notional_quote": round(lc.raw_notional_quote, 4),
                "effective_notional_quote": round(lc.effective_notional_quote, 4),
                "effective_notional_base": round(lc.effective_notional_base, 4),
                "ccy": ctx.ccy,
                "fx_rate": lc.fx_rate,
                "contract_multiplier": lc.contract_multiplier,
                "rounding_amplification": round(lc.rounding_amplification, 4),
                "stop_pct": round(lc.stop_pct or 0.0, 4),
                "effective_stop_pct": round(lc.effective_stop_pct or 0.0, 4),
                "fee_bps": cfg.estimated_fee_bps,
                "slippage_bps": cfg.estimated_slippage_bps,
                "gap_risk_multiplier": cfg.gap_risk_multiplier,
            }
            if lc.projected_loss_pct > cfg.max_loss_per_trade_pct + _EPS:
                amp_note = f" (rounded {lc.rounding_amplification:.2f}x)" if lc.rounding_amplification > 1.001 else ""
                return [RiskCheck(
                    self.name, False, "TRADE_RISK_EXCEEDS_LIMIT",
                    f"projected loss {lc.projected_loss_pct:.2f}% > {cfg.max_loss_per_trade_pct:.2f}%{amp_note}",
                    det,
                )]
            return [RiskCheck(
                self.name, True, "OK",
                f"projected loss {lc.projected_loss_pct:.2f}% <= {cfg.max_loss_per_trade_pct:.2f}%",
                det,
            )]
        if lc is None or ctx.equity_base is None or ctx.equity_base <= 0:
            if cfg.require_risk_inputs:
                return [RiskCheck(
                    self.name, False, "RISK_INPUT_MISSING_FAIL_CLOSED",
                    "Fail-Closed: positive notional (or quantity) and equity required",
                    {"equity_base": ctx.equity_base},
                )]
            return [RiskCheck(self.name, True, "SKIPPED_BY_CONFIG", "require_risk_inputs=False")]
        return [RiskCheck(
            self.name, False, "RISK_UNCOMPUTABLE_INVALID_STOP",
            "Fail-Closed: cannot compute projected trade loss without valid stop_price",
        )]


class AccountFreshnessAndCoverageRule:
    """Enforces independent `status` timestamp freshness + positive/directional live stop coverage."""

    name = "EXISTING_STOP_COVERAGE"

    def evaluate(self, ctx: EvaluationContext) -> list[RiskCheck]:
        cfg = ctx.config
        out: list[RiskCheck] = []
        enforce_fresh = cfg.require_live_context and cfg.context_max_age_seconds > 0
        uses_server_state = ctx.has_context_provider and (not cfg.trust_request_positions or not cfg.trust_request_equity)

        if uses_server_state and enforce_fresh:
            if ctx.status_age_s is None:
                out.append(RiskCheck(
                    "ACCOUNT_CONTEXT_FRESHNESS", False, "ACCOUNT_CONTEXT_TIMESTAMP_MISSING_FAIL_CLOSED",
                    "Fail-Closed: status snapshot missing valid captured_at/checked_at timestamp",
                    {"max_age_seconds": cfg.context_max_age_seconds},
                ))
            elif ctx.status_age_s > cfg.context_max_age_seconds:
                age_txt = "future_clock_skew" if math.isinf(ctx.status_age_s) else f"{int(ctx.status_age_s)}s"
                out.append(RiskCheck(
                    "ACCOUNT_CONTEXT_FRESHNESS", False, "ACCOUNT_CONTEXT_STALE_FAIL_CLOSED",
                    f"Fail-Closed: account status snapshot age {age_txt} > {int(cfg.context_max_age_seconds)}s",
                    {"status_age_seconds": None if math.isinf(ctx.status_age_s) else round(ctx.status_age_s, 1)},
                ))
            else:
                out.append(RiskCheck(
                    "ACCOUNT_CONTEXT_FRESHNESS", True, "OK",
                    f"status_age={int(ctx.status_age_s)}s <= {int(cfg.context_max_age_seconds)}s",
                ))

        if ctx.live_positions is None:
            if cfg.require_risk_inputs:
                out.append(RiskCheck(
                    self.name, False, "POSITION_STATE_MISSING_FAIL_CLOSED",
                    "Fail-Closed: open_positions required (pass open_positions=[] or attach context_provider)",
                ))
            return out

        unprotected: list[str] = []
        reasons: dict[str, str] = {}
        for p in ctx.live_positions:
            psym = _row_instrument_keys(p)[0] if _row_instrument_keys(p) else "UNKNOWN"
            ok, reason = check_open_position_stop(
                p, require_direction_when_mark_present=cfg.require_position_direction_when_mark_present
            )
            if not ok:
                unprotected.append(psym)
                reasons[psym] = reason

        if cfg.fail_closed_on_unprotected and unprotected:
            out.append(RiskCheck(
                self.name, False, "EXISTING_POSITION_UNPROTECTED",
                f"Fail-Closed: open position(s) missing valid positive exchange stop-loss: {', '.join(unprotected[:5])}",
                {"unprotected_symbols": unprotected[:10], "reasons": reasons},
            ))
        else:
            out.append(RiskCheck(self.name, True, "OK", f"{len(ctx.live_positions)} open positions verified"))
        return out


class PortfolioExposureRule:
    """Enforces slot, sector & gross leverage caps across BOTH open positions AND active in-flight reservations."""

    name = "PORTFOLIO_EXPOSURE"

    def evaluate(self, ctx: EvaluationContext) -> list[RiskCheck]:
        cfg = ctx.config
        if ctx.live_positions is None:
            if cfg.require_risk_inputs:
                return [
                    RiskCheck("MAX_OPEN_POSITIONS", False, "POSITION_STATE_MISSING_FAIL_CLOSED", "open_positions unavailable"),
                    RiskCheck("SECTOR_SLOT_CAP", False, "POSITION_STATE_MISSING_FAIL_CLOSED", "open_positions unavailable"),
                    RiskCheck("TOTAL_LEVERAGE_CAP", False, "POSITION_STATE_MISSING_FAIL_CLOSED", "open_positions unavailable"),
                ]
            live_pos: list[dict[str, Any]] = []
        else:
            live_pos = ctx.live_positions

        resvs = [r for r in ctx.active_reservations if str(r.get("kind") or "ENTRY") == "ENTRY"]
        open_keys = [(_row_instrument_keys(p)[0] if _row_instrument_keys(p) else "") for p in live_pos]
        resv_keys = [str(r.get("instrument_key") or "") for r in resvs]
        total_slots = len(live_pos) + len(resvs)

        pos_sectors = [cfg.resolve_sector(_row_instrument_keys(p)) for p in live_pos]
        resv_sectors = [str(r.get("sector") or "other") for r in resvs]
        same_sec_cnt = sum(1 for s in pos_sectors + resv_sectors if s == ctx.sector)

        is_existing = ctx.instrument.canonical_key in open_keys or ctx.instrument.canonical_key in resv_keys
        is_addon_exempt = cfg.allow_addon_bypass_caps and is_existing

        out: list[RiskCheck] = []
        if total_slots >= cfg.max_open_positions and not is_addon_exempt:
            out.append(RiskCheck(
                "MAX_OPEN_POSITIONS", False, "POSITION_SLOT_FULL",
                f"open({len(live_pos)}) + inflight({len(resvs)}) = {total_slots} >= limit {cfg.max_open_positions}",
                {"open_count": len(live_pos), "inflight_count": len(resvs), "limit": cfg.max_open_positions},
            ))
        else:
            out.append(RiskCheck(
                "MAX_OPEN_POSITIONS", True, "OK",
                f"open({len(live_pos)}) + inflight({len(resvs)}) = {total_slots} / {cfg.max_open_positions}",
            ))

        sec_limit = cfg.max_other_sector_positions if ctx.sector == "other" else cfg.max_sector_positions
        if same_sec_cnt >= sec_limit and not is_addon_exempt:
            out.append(RiskCheck(
                "SECTOR_SLOT_CAP", False, "SECTOR_CORRELATION_CAP",
                f"sector {ctx.sector} has {same_sec_cnt} (incl. inflight) >= {sec_limit}",
                {"sector": ctx.sector, "sector_open_plus_inflight": same_sec_cnt, "limit": sec_limit},
            ))
        else:
            out.append(RiskCheck("SECTOR_SLOT_CAP", True, "OK", f"sector {ctx.sector}: {same_sec_cnt} / {sec_limit}"))

        lc = ctx.loss_calc
        if lc is not None and lc.effective_notional_base > 0 and ctx.equity_base and ctx.equity_base > 0:
            cur_notional = 0.0
            missing_notional: list[str] = []
            for p in live_pos:
                pn, ok_n = position_notional_base(
                    p,
                    cfg=cfg,
                    status_fx_rates=ctx.status.get("fx_rates") if isinstance(ctx.status, dict) else None,
                    account_ccy=ctx.ccy,
                )
                if not ok_n:
                    missing_notional.append(_row_instrument_keys(p)[0] if _row_instrument_keys(p) else "UNKNOWN")
                else:
                    cur_notional += pn
            inflight_notional = sum(abs(float(r.get("notional_base") or 0.0)) for r in resvs)
            if missing_notional and cfg.require_risk_inputs:
                out.append(RiskCheck(
                    "TOTAL_LEVERAGE_CAP", False, "POSITION_NOTIONAL_MISSING_FAIL_CLOSED",
                    f"Fail-Closed: open position(s) missing computable notional: {', '.join(missing_notional[:5])}",
                    {"symbols": missing_notional[:10]},
                ))
            else:
                proj_lev = (cur_notional + inflight_notional + lc.effective_notional_base) / ctx.equity_base
                det = {
                    "projected_leverage": round(proj_lev, 4),
                    "limit": cfg.max_total_leverage,
                    "open_notional_base": round(cur_notional, 2),
                    "inflight_notional_base": round(inflight_notional, 2),
                    "order_notional_base": round(lc.effective_notional_base, 2),
                }
                if proj_lev > cfg.max_total_leverage + _EPS:
                    out.append(RiskCheck(
                        "TOTAL_LEVERAGE_CAP", False, "LEVERAGE_EXCEEDS_LIMIT",
                        f"projected {proj_lev:.2f}x (incl. inflight {inflight_notional:.2f}) > {cfg.max_total_leverage:.2f}x",
                        det,
                    ))
                else:
                    out.append(RiskCheck(
                        "TOTAL_LEVERAGE_CAP", True, "OK",
                        f"projected {proj_lev:.2f}x <= {cfg.max_total_leverage:.2f}x",
                        det,
                    ))
        elif cfg.require_risk_inputs:
            out.append(RiskCheck(
                "TOTAL_LEVERAGE_CAP", False, "LEVERAGE_INPUT_MISSING_FAIL_CLOSED",
                "Fail-Closed: positive notional and equity required to enforce max_total_leverage",
            ))
        else:
            out.append(RiskCheck("TOTAL_LEVERAGE_CAP", True, "SKIPPED_BY_CONFIG", "require_risk_inputs=False"))
        return out


class MacroCalendarRule:
    """Word-boundary FOMC / macro blackout guard (`FEDEX` will never match `\\bFED\\b`)."""

    name = "MACRO_BLACKOUT"

    def evaluate(self, ctx: EvaluationContext) -> list[RiskCheck]:
        cfg = ctx.config
        if not cfg.fomc_blackout_enabled:
            return [RiskCheck(self.name, True, "DISABLED_BY_CONFIG", "fomc_blackout_enabled=False")]
        has_cal = ctx.has_context_provider and isinstance(ctx.news.get("calendar"), list)
        if not has_cal:
            if cfg.require_live_context:
                return [RiskCheck(self.name, False, "MACRO_CONTEXT_UNAVAILABLE_FAIL_CLOSED",
                                  "Fail-Closed: fomc_blackout_enabled=True requires live calendar context_provider")]
            return [RiskCheck(self.name, True, "SKIPPED_NO_CONTEXT_BY_CONFIG", "require_live_context=False")]
        if cfg.require_live_context and cfg.context_max_age_seconds > 0 and ctx.news_age_s is None:
            return [RiskCheck(self.name, False, "MACRO_CONTEXT_TIMESTAMP_MISSING_FAIL_CLOSED",
                              "Fail-Closed: calendar news snapshot missing checked_at/captured_at")]
        if cfg.context_max_age_seconds > 0 and ctx.news_age_s is not None and ctx.news_age_s > cfg.context_max_age_seconds:
            age_txt = "future_clock_skew" if math.isinf(ctx.news_age_s) else f"{int(ctx.news_age_s)}s"
            return [RiskCheck(self.name, False, "MACRO_CONTEXT_STALE_FAIL_CLOSED",
                              f"Fail-Closed: calendar context age {age_txt} > {int(cfg.context_max_age_seconds)}s")]

        hits: list[str] = []
        for row in ctx.news.get("calendar") or []:
            if not isinstance(row, dict):
                continue
            dt = parse_iso_utc(row.get("scheduled_at") or row.get("pub_time") or row.get("start_date") or row.get("event_date"))
            if not dt:
                continue
            hrs = (dt - ctx.now).total_seconds() / 3600.0
            title = str(row.get("title") or "").strip()
            if title and MACRO_KEYWORD_RE.search(title) and -1.0 <= hrs <= cfg.fomc_blackout_hours:
                hits.append(f"{title[:40]} ({hrs:+.1f}h)")
        if hits:
            return [RiskCheck(self.name, False, "FOMC_MACRO_BLACKOUT_ACTIVE", "; ".join(hits[:2]),
                              {"events": hits[:2], "window_hours": cfg.fomc_blackout_hours})]
        return [RiskCheck(self.name, True, "OK", f"fomc_window={cfg.fomc_blackout_hours:.0f}h clear")]


class EarningsGuardRule:
    """±24h symbol-matched earnings blackout window."""

    name = "EARNINGS_GUARD"

    def evaluate(self, ctx: EvaluationContext) -> list[RiskCheck]:
        cfg = ctx.config
        if not cfg.earnings_guard_enabled:
            return [RiskCheck(self.name, True, "DISABLED_BY_CONFIG", "earnings_guard_enabled=False")]
        has_cal = ctx.has_context_provider and isinstance(ctx.news.get("calendar"), list)
        if not has_cal:
            if cfg.require_live_context:
                return [RiskCheck(self.name, False, "EARNINGS_CONTEXT_UNAVAILABLE_FAIL_CLOSED",
                                  "Fail-Closed: earnings_guard_enabled=True requires live calendar context_provider")]
            return [RiskCheck(self.name, True, "SKIPPED_NO_CONTEXT_BY_CONFIG", "require_live_context=False")]
        if cfg.require_live_context and cfg.context_max_age_seconds > 0 and ctx.news_age_s is None:
            return [RiskCheck(self.name, False, "EARNINGS_CONTEXT_TIMESTAMP_MISSING_FAIL_CLOSED",
                              "Fail-Closed: earnings calendar snapshot missing checked_at/captured_at")]
        if cfg.context_max_age_seconds > 0 and ctx.news_age_s is not None and ctx.news_age_s > cfg.context_max_age_seconds:
            age_txt = "future_clock_skew" if math.isinf(ctx.news_age_s) else f"{int(ctx.news_age_s)}s"
            return [RiskCheck(self.name, False, "EARNINGS_CONTEXT_STALE_FAIL_CLOSED",
                              f"Fail-Closed: calendar context age {age_txt} > {int(cfg.context_max_age_seconds)}s")]

        lookup_set = set(ctx.instrument.lookup_keys())
        hits: list[str] = []
        for row in ctx.news.get("calendar") or []:
            if not isinstance(row, dict):
                continue
            dt = parse_iso_utc(row.get("scheduled_at") or row.get("pub_time") or row.get("start_date") or row.get("event_date"))
            if not dt:
                continue
            hrs = (dt - ctx.now).total_seconds() / 3600.0
            row_keys = set(_row_instrument_keys(row))
            if row_keys & lookup_set and -24.0 <= hrs <= 24.0:
                hits.append(f"{ctx.instrument.canonical_key} earnings in {hrs:+.1f}h")
        if hits:
            return [RiskCheck(self.name, False, "EARNINGS_WINDOW_24H_PROTECTION", "; ".join(hits[:2]), {"events": hits[:2]})]
        return [RiskCheck(self.name, True, "OK", "no ±24h earnings conflict")]


class NewsCatalystVetoRule:
    """24h-freshness counter-news VETO gate with independent status & news freshness."""

    name = "NEWS_CATALYST_VETO"

    def evaluate(self, ctx: EvaluationContext) -> list[RiskCheck]:
        cfg = ctx.config
        if not cfg.news_veto_enabled:
            return [RiskCheck(self.name, True, "DISABLED_BY_CONFIG", "news_veto_enabled=False")]
        has_cat = ctx.has_context_provider and isinstance(ctx.status.get("catalyst_veto"), dict)
        has_ev = ctx.has_context_provider and isinstance(ctx.news.get("events"), list)
        if not (has_cat or has_ev):
            if cfg.require_live_context:
                return [RiskCheck(self.name, False, "NEWS_CONTEXT_UNAVAILABLE_FAIL_CLOSED",
                                  "Fail-Closed: news_veto_enabled=True requires live news/catalyst context_provider")]
            return [RiskCheck(self.name, True, "SKIPPED_NO_CONTEXT_BY_CONFIG", "require_live_context=False")]

        enforce_fresh = cfg.require_live_context and cfg.context_max_age_seconds > 0
        if enforce_fresh and ((has_ev and ctx.news_age_s is None) or (has_cat and ctx.status_age_s is None)):
            return [RiskCheck(self.name, False, "NEWS_CONTEXT_TIMESTAMP_MISSING_FAIL_CLOSED",
                              "Fail-Closed: news/catalyst snapshot missing valid checked_at/captured_at")]
        stale_ages = []
        if cfg.context_max_age_seconds > 0:
            if has_ev and ctx.news_age_s is not None and ctx.news_age_s > cfg.context_max_age_seconds:
                stale_ages.append(ctx.news_age_s)
            if has_cat and ctx.status_age_s is not None and ctx.status_age_s > cfg.context_max_age_seconds:
                stale_ages.append(ctx.status_age_s)
        if stale_ages:
            worst = max(stale_ages)
            age_txt = "future_clock_skew" if math.isinf(worst) else f"{int(worst)}s"
            return [RiskCheck(self.name, False, "NEWS_CONTEXT_STALE_FAIL_CLOSED",
                              f"Fail-Closed: news/catalyst context age {age_txt} > {int(cfg.context_max_age_seconds)}s")]

        lookup_set = set(ctx.instrument.lookup_keys())
        max_age_sec = cfg.news_freshness_hours * 3600.0
        hits: list[str] = []

        cv_active = (ctx.status.get("catalyst_veto") or {}).get("active") or {}
        if isinstance(cv_active, dict):
            for k, vrow in cv_active.items():
                if not isinstance(vrow, dict):
                    continue
                k_norm = str(k).strip().upper()
                k_sym = normalize_symbol(k, preserve_exchange_suffix=True)
                if k_norm not in lookup_set and k_sym not in lookup_set:
                    continue
                until_dt = parse_iso_utc(vrow.get("until"))
                if until_dt and until_dt <= ctx.now:
                    continue
                verdict = str(vrow.get("verdict") or "").upper()
                if (ctx.side == "SHORT" and "BULLISH" in verdict) or (ctx.side == "LONG" and "BEARISH" in verdict) or not verdict:
                    hits.append(str(vrow.get("headline") or vrow.get("summary_en") or vrow.get("summary_zh") or verdict or "CATALYST_VETO"))

        for ev in (ctx.news.get("events") or []):
            if not isinstance(ev, dict):
                continue
            if "VETO" not in str(ev.get("use_state") or "").upper():
                continue
            maps = set()
            for m in (ev.get("mappings") or []):
                if isinstance(m, dict):
                    maps.update(_row_instrument_keys(m))
            if not (maps & lookup_set):
                continue
            rec0 = (ev.get("records") or [{}])[0]
            pub_dt = parse_iso_utc(rec0.get("published_at") or rec0.get("available_at"))
            if pub_dt and (ctx.now - pub_dt).total_seconds() > max_age_sec:
                continue
            hits.append(str(rec0.get("title") or ev.get("title") or "CATALYST_VETO")[:80])

        if hits:
            return [RiskCheck(self.name, False, "CATALYST_VETO_ACTIVE", hits[0], {"headlines": hits[:2]})]
        return [RiskCheck(self.name, True, "OK", "no active counter-catalyst veto")]


class EntryPauseRule:
    name = "ENTRY_PAUSE"

    def evaluate(self, ctx: EvaluationContext) -> list[RiskCheck]:
        ep = ctx.entry_pause
        if ep.get("active"):
            detail = str(ep.get("reason") or "Holiday / thin-market entry pause active")
            if ep.get("until"):
                detail += f" (until {ep['until']})"
            return [RiskCheck(
                self.name, False, REASON_ENTRY_PAUSE_ACTIVE, detail,
                {"reason": ep.get("reason"), "until": ep.get("until"), "remaining_minutes": ep.get("remaining_minutes")},
            )]
        return [RiskCheck(self.name, True, "OK", "entry pause inactive")]


def default_rule_pipeline() -> list[Rule]:
    """Return the default ordered list of deterministic Fail-Closed rules."""
    return [
        InputSchemaRule(),
        StopLossRule(),
        StopWidthCeilingRule(),
        PriceDeviationRule(),
        MaxOrderNotionalRule(),
        OrderRateLimitRule(),
        AccountCircuitBreakerRule(),
        SingleTradeRiskBudgetRule(),
        AccountFreshnessAndCoverageRule(),
        PortfolioExposureRule(),
        MacroCalendarRule(),
        EarningsGuardRule(),
        NewsCatalystVetoRule(),
        EntryPauseRule(),
    ]
