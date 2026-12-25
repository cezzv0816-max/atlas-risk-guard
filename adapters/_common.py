"""Shared atomic snapshot writer & strict full-size stop coverage utilities for read-only adapters.

Security contract enforced by ALL adapters in `adapters/`:
  1. Read-only access ONLY — never request order placement, margin modification, or withdrawal permissions.
  2. Never fabricate `captured_at` when an exchange timestamp is missing (emit `None` -> Fail-Closed).
  3. Never fabricate fresh `"news"` / macro / earnings timestamps (always emit `"news": None`).
  4. Require >= 99.9% protective stop-order quantity coverage before setting `exchange_stop_price`.
"""
from __future__ import annotations

import json
import os
import pathlib
import tempfile
from typing import Any


def atomic_write_snapshot(path: pathlib.Path | str, snapshot: dict[str, Any]) -> None:
    """Atomically write broker context JSON with `flush + os.fsync + os.replace`."""
    target = pathlib.Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    body = json.dumps(snapshot, ensure_ascii=False, indent=2).encode("utf-8") + b"\n"
    fd, tmp = tempfile.mkstemp(dir=str(target.parent), prefix=".atlas-ctx-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(body)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, str(target))
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def reconcile_stop_coverage(
    *,
    direction: str,
    position_size: float,
    mark_price: float,
    stop_orders: list[tuple[bool, float, float, bool]],
) -> tuple[float | None, float]:
    """Reconcile protective stop coverage across stop trigger orders.

    Each tuple in `stop_orders` is `(is_sell_stop, trigger_price, order_size, covers_full_position)`.
    Returns `(conservative_stop_price_or_None, coverage_ratio_0_to_1)`.
    """
    pos_sz = abs(float(position_size))
    if pos_sz <= 0.0 or mark_price <= 0.0:
        return None, 0.0

    covered = 0.0
    protective_prices: list[float] = []
    for is_sell_stop, trig_px, ord_sz, covers_full in stop_orders:
        if trig_px <= 0.0:
            continue
        is_protective = (direction == "LONG" and is_sell_stop and trig_px < mark_price) or (
            direction == "SHORT" and (not is_sell_stop) and trig_px > mark_price
        )
        if not is_protective:
            continue
        eff_sz = pos_sz if (covers_full and ord_sz <= 0.0) else abs(ord_sz)
        if eff_sz <= 0.0:
            continue
        covered += eff_sz
        protective_prices.append(trig_px)

    ratio = min(1.0, covered / pos_sz)
    if protective_prices and covered + 1e-9 >= pos_sz * 0.999:
        # Conservative worst-case protective stop price (furthest from mark)
        worst_stop = min(protective_prices) if direction == "LONG" else max(protective_prices)
        return round(worst_stop, 8), round(ratio, 4)
    return None, round(ratio, 4)


def build_honest_broker_snapshot(
    *,
    venue: str,
    captured_at: str | None,
    equity: float,
    currency: str,
    positions: list[dict[str, Any]],
    reference_prices: dict[str, float],
    instrument_specs: dict[str, dict[str, Any]] | None = None,
    fx_rates: dict[str, float] | None = None,
) -> dict[str, Any]:
    """Build an honest broker-only context snapshot (`news: None` — never fabricated!)."""
    status: dict[str, Any] = {
        "schema": "atlas_broker_context_v2",
        "venue": str(venue).strip().upper(),
        "captured_at": captured_at,
        "reference_prices": dict(reference_prices),
        "operator_summary": {
            "account_balance": {
                "equity": round(float(equity), 6),
                "currency": str(currency or "USD").strip().upper(),
            },
            "position_exposure": {
                "status": "COMPLETE",
                "position_count": len(positions),
                "rows": positions,
            },
        },
    }
    if instrument_specs:
        status["instrument_specs"] = dict(instrument_specs)
    if fx_rates:
        status["fx_rates"] = dict(fx_rates)
    return {
        "status": status,
        # Explicitly unmonitored: never fabricate a fresh checked_at or empty calendar/events!
        "news": None,
    }
