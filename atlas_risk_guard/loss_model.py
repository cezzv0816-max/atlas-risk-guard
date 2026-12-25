"""Exchange rounding & worst-case single-trade loss model (v2.0).

Features:
  - Non-weakening merge of configured `symbol_exchange_filters` and request `min_notional`/`step_size`.
  - Futures/CFD `contract_multiplier` + consistency validation against caller-provided `notional`.
  - Multi-currency `fx_rate` conversion (quote currency -> account base currency).
  - Explicit round-trip `estimated_fee_bps`, `estimated_slippage_bps`, and `gap_risk_multiplier`.
"""
from __future__ import annotations

import math

from .models import LossCalculation

_EPS = 1e-9


def apply_exchange_rounding(
    raw_notional_quote: float,
    entry_price: float | None,
    contract_multiplier: float,
    min_notional: float | None,
    step_size: float | None,
) -> tuple[float, float | None, float]:
    """Apply `step_size` (on contracts/units) and `min_notional` (on quote notional) round-up rules.

    Monotonic invariant: `effective_notional_quote >= raw_notional_quote` for all positive inputs.
    """
    unit_notional = (entry_price * contract_multiplier) if (entry_price is not None and entry_price > 0) else None
    eff_notional = raw_notional_quote
    eff_qty = (raw_notional_quote / unit_notional) if (unit_notional and unit_notional > 0) else None

    if step_size is not None and step_size > 0 and unit_notional and unit_notional > 0:
        raw_qty = eff_notional / unit_notional
        steps = max(1, math.ceil((raw_qty / step_size) - 1e-12))
        eff_qty = steps * step_size
        eff_notional = eff_qty * unit_notional

    if min_notional is not None and min_notional > 0 and eff_notional + _EPS < min_notional:
        if step_size is not None and step_size > 0 and unit_notional and unit_notional > 0:
            min_steps = max(1, math.ceil(((min_notional / unit_notional) / step_size) - 1e-12))
            eff_qty = min_steps * step_size
            eff_notional = eff_qty * unit_notional
        else:
            eff_notional = min_notional
            if unit_notional and unit_notional > 0:
                eff_qty = eff_notional / unit_notional

    amp = (eff_notional / raw_notional_quote) if raw_notional_quote > 0 else 1.0
    return eff_notional, eff_qty, amp


def compute_loss_projection(
    *,
    raw_notional_quote: float,
    entry_price: float | None,
    stop_pct: float | None,
    equity_base: float | None,
    contract_multiplier: float = 1.0,
    fx_rate: float = 1.0,
    cfg_min_notional: float | None = None,
    cfg_step_size: float | None = None,
    req_min_notional: float | None = None,
    req_step_size: float | None = None,
    estimated_fee_bps: float = 10.0,
    estimated_slippage_bps: float = 10.0,
    gap_risk_multiplier: float = 1.0,
) -> LossCalculation:
    """Compute worst-case post-rounding notional and projected account-equity loss %.

    Security invariant: caller `req_min_notional` / `req_step_size` can NEVER produce a smaller
    `effective_notional_quote` than the operator-configured `cfg_min_notional` / `cfg_step_size`.
    """
    eff_min_notional = max(
        [v for v in (cfg_min_notional, req_min_notional) if v is not None and v > 0],
        default=None,
    )
    candidates: list[tuple[float, float | None, float, float | None]] = []
    if cfg_step_size is not None and cfg_step_size > 0:
        c_not, c_qty, c_amp = apply_exchange_rounding(
            raw_notional_quote, entry_price, contract_multiplier, eff_min_notional, cfg_step_size
        )
        candidates.append((c_not, c_qty, c_amp, cfg_step_size))
    if req_step_size is not None and req_step_size > 0:
        r_not, r_qty, r_amp = apply_exchange_rounding(
            raw_notional_quote, entry_price, contract_multiplier, eff_min_notional, req_step_size
        )
        candidates.append((r_not, r_qty, r_amp, req_step_size))

    if candidates:
        eff_not_quote, eff_qty, amp, eff_step = max(candidates, key=lambda x: x[0])
    else:
        eff_not_quote, eff_qty, amp = apply_exchange_rounding(
            raw_notional_quote, entry_price, contract_multiplier, eff_min_notional, None
        )
        eff_step = None

    eff_not_base = eff_not_quote * fx_rate
    eff_stop_pct: float | None = None
    proj_loss_pct: float | None = None
    if stop_pct is not None:
        buffer_pct = (max(0.0, estimated_fee_bps) + max(0.0, estimated_slippage_bps)) / 100.0
        eff_stop_pct = stop_pct * max(1.0, gap_risk_multiplier) + buffer_pct
        if equity_base is not None and equity_base > 0:
            proj_loss_pct = (eff_not_base * (eff_stop_pct / 100.0)) / equity_base * 100.0

    return LossCalculation(
        raw_notional_quote=raw_notional_quote,
        effective_notional_quote=eff_not_quote,
        effective_notional_base=eff_not_base,
        effective_qty=eff_qty,
        rounding_amplification=amp,
        fx_rate=fx_rate,
        contract_multiplier=contract_multiplier,
        stop_pct=stop_pct,
        effective_stop_pct=eff_stop_pct,
        projected_loss_pct=proj_loss_pct,
        min_notional_applied=eff_min_notional,
        step_size_applied=eff_step,
    )
