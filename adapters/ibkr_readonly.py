#!/usr/bin/env python3
"""Read-only Interactive Brokers (IBKR TWS / Gateway) reconciler -> atomic `broker_context.json`.

Security guarantees:
  - Connects with `readonly=True` when using `ib_async` / `ib_insync` (zero order-submission capability).
  - Pure reconciliation logic (`build_context_snapshot`) has ZERO third-party dependencies and runs
    offline via `--self-test`.
  - Extracts exact account `NetLiquidation` + account `currency`, authoritative futures/options
    `contract_multiplier` & `quote_ccy` into `status.instrument_specs`, live reference prices, and
    reconciles open `STP` / `STP LMT` / `TRAIL` stop orders requiring >= 99.9% quantity coverage.
  - Emits `"news": None` (never fabricates macro/earnings/news freshness!).

Usage:
    python adapters/ibkr_readonly.py --host 127.0.0.1 --port 7497 --out data/broker_context.json
    python adapters/ibkr_readonly.py --self-test
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import pathlib
import sys
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from adapters._common import atomic_write_snapshot, build_honest_broker_snapshot, reconcile_stop_coverage


def build_context_snapshot(
    *,
    equity: float,
    currency: str,
    positions_raw: list[dict[str, Any]],
    open_orders_raw: list[dict[str, Any]],
    captured_at: str | None,
    reference_prices_extra: dict[str, float] | None = None,
    fx_rates: dict[str, float] | None = None,
) -> dict[str, Any]:
    """Pure reconciler converting normalized IBKR portfolio + open-order records to Atlas broker context."""
    ref_prices: dict[str, float] = dict(reference_prices_extra or {})
    instrument_specs: dict[str, dict[str, Any]] = {}

    stops_by_key: dict[str, list[tuple[bool, float, float, bool]]] = {}
    for ord_row in open_orders_raw:
        if not isinstance(ord_row, dict):
            continue
        otype = str(ord_row.get("orderType") or "").upper()
        if otype not in ("STP", "STP LMT", "TRAIL", "TRAIL LIMIT"):
            continue
        status = str(ord_row.get("status") or "Submitted").lower()
        if status in ("cancelled", "filled", "inactive", "apicancelled"):
            continue
        sym = str(ord_row.get("symbol") or "").strip().upper()
        exch = str(ord_row.get("exchange") or "IBKR").strip().upper()
        try:
            trig_px = float(ord_row.get("auxPrice") or ord_row.get("stopPrice") or 0.0)
            rem_qty = abs(float(ord_row.get("remaining") if ord_row.get("remaining") is not None else ord_row.get("totalQuantity") or 0.0))
        except (TypeError, ValueError):
            continue
        if not sym or trig_px <= 0 or rem_qty <= 0:
            continue
        is_sell = str(ord_row.get("action") or "").upper() == "SELL"
        stops_by_key.setdefault(f"{exch}:{sym}", []).append((is_sell, trig_px, rem_qty, False))
        stops_by_key.setdefault(sym, []).append((is_sell, trig_px, rem_qty, False))

    positions: list[dict[str, Any]] = []
    for p in positions_raw:
        if not isinstance(p, dict):
            continue
        sym = str(p.get("symbol") or "").strip().upper()
        exch = str(p.get("exchange") or "IBKR").strip().upper()
        qty = float(p.get("position") or 0.0)
        if not sym or abs(qty) == 0.0:
            continue
        mult = float(p.get("multiplier") or 1.0)
        qccy = str(p.get("currency") or currency).strip().upper()
        mark_px = float(p.get("marketPrice") or p.get("avgCost") or 0.0)
        direction = "LONG" if qty > 0 else "SHORT"
        notional_quote = abs(qty) * mult * mark_px

        key = f"{exch}:{sym}"
        if mark_px > 0:
            ref_prices[key] = round(mark_px, 8)
            ref_prices[sym] = round(mark_px, 8)
        instrument_specs[key] = {"contract_multiplier": mult, "quote_ccy": qccy}

        cand_stops = stops_by_key.get(key) or stops_by_key.get(sym) or []
        matched_stop, cov_ratio = reconcile_stop_coverage(
            direction=direction,
            position_size=abs(qty),
            mark_price=mark_px,
            stop_orders=cand_stops,
        )
        positions.append({
            "venue": exch,
            "symbol": sym,
            "direction": direction,
            "signed_quantity": str(qty),
            "contract_multiplier": mult,
            "quote_ccy": qccy,
            "mark_price": str(round(mark_px, 8)),
            "net_notional": str(round(notional_quote, 4)),
            "exchange_stop_price": matched_stop,
            "stop_coverage_ratio": cov_ratio,
        })

    return build_honest_broker_snapshot(
        venue="IBKR",
        captured_at=captured_at,
        equity=equity,
        currency=currency,
        positions=positions,
        reference_prices=ref_prices,
        instrument_specs=instrument_specs,
        fx_rates=fx_rates,
    )


def _fetch_live_ibkr(host: str, port: int, client_id: int) -> dict[str, Any]:
    try:
        from ib_async import IB  # type: ignore[import-not-found]
    except ImportError:
        try:
            from ib_insync import IB  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError("Install optional `ib_async` (or `ib_insync`) to connect to live IBKR TWS/Gateway.") from exc

    ib = IB()
    ib.connect(host, port, clientId=client_id, readonly=True)
    try:
        now_iso = datetime.now(timezone.utc).isoformat()
        equity = 0.0
        acct_ccy = "USD"
        for row in ib.accountSummary():
            if row.tag == "NetLiquidation":
                equity = float(row.value)
                acct_ccy = str(row.currency or "USD").upper()
                break
        pos_raw = []
        for pf in ib.portfolio():
            c = pf.contract
            pos_raw.append({
                "symbol": c.symbol,
                "exchange": c.primaryExchange or c.exchange or "IBKR",
                "position": float(pf.position),
                "multiplier": float(c.multiplier or 1.0),
                "currency": c.currency or acct_ccy,
                "marketPrice": float(pf.marketPrice or pf.averageCost or 0.0),
            })
        ord_raw = []
        for tr in ib.openTrades():
            c = tr.contract
            o = tr.order
            ord_raw.append({
                "symbol": c.symbol,
                "exchange": c.primaryExchange or c.exchange or "IBKR",
                "orderType": o.orderType,
                "action": o.action,
                "auxPrice": float(o.auxPrice or 0.0),
                "remaining": float(tr.orderStatus.remaining or o.totalQuantity or 0.0),
                "status": tr.orderStatus.status,
            })
        return build_context_snapshot(
            equity=equity, currency=acct_ccy, positions_raw=pos_raw, open_orders_raw=ord_raw, captured_at=now_iso
        )
    finally:
        ib.disconnect()


def _self_test() -> None:
    now_iso = datetime.now(timezone.utc).isoformat()
    snap = build_context_snapshot(
        equity=50000.0,
        currency="USD",
        positions_raw=[
            {"symbol": "MNQ", "exchange": "CME", "position": 2, "multiplier": 2.0, "currency": "USD", "marketPrice": 21000.0},
            {"symbol": "AAPL", "exchange": "NASDAQ", "position": 100, "multiplier": 1.0, "currency": "USD", "marketPrice": 230.0},
        ],
        open_orders_raw=[
            {"symbol": "MNQ", "exchange": "CME", "orderType": "STP", "action": "SELL", "auxPrice": 20700.0, "remaining": 2, "status": "Submitted"},
            {"symbol": "AAPL", "exchange": "NASDAQ", "orderType": "STP", "action": "SELL", "auxPrice": 220.0, "remaining": 50, "status": "Submitted"},
        ],
        captured_at=now_iso,
    )
    rows = snap["status"]["operator_summary"]["position_exposure"]["rows"]
    assert rows[0]["symbol"] == "MNQ" and rows[0]["exchange_stop_price"] == 20700.0 and rows[0]["stop_coverage_ratio"] == 1.0
    assert rows[1]["symbol"] == "AAPL" and rows[1]["exchange_stop_price"] is None and rows[1]["stop_coverage_ratio"] == 0.5
    assert snap["status"]["instrument_specs"]["CME:MNQ"]["contract_multiplier"] == 2.0
    assert snap["news"] is None
    print("IBKR_ADAPTER_SELF_TEST_OK:", json.dumps(rows))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only IBKR TWS/Gateway reconciler (readonly=True).")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=7497)
    parser.add_argument("--client-id", type=int, default=99)
    parser.add_argument("--out", default="data/broker_context.json")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)

    if args.self_test:
        _self_test()
        return 0
    snap = _fetch_live_ibkr(args.host, args.port, args.client_id)
    atomic_write_snapshot(args.out, snap)
    print(f"Wrote IBKR read-only snapshot -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
