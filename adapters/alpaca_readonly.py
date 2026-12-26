#!/usr/bin/env python3
"""Zero-dependency, read-only Alpaca Markets reconciler -> atomic `broker_context.json`.

Designed to pair directly with `atlas-mcp-proxy -- alpaca-mcp-server` (Paper or Live):
  - 100% Python stdlib (`urllib.request`) — zero third-party packages.
  - Calls strictly read-only GET endpoints (`/v2/clock`, `/v2/account`, `/v2/positions`,
    `/v2/orders?status=open&nested=true`). Never submits, modifies, or cancels orders.
  - Defaults to Paper Trading (`https://paper-api.alpaca.markets`); pass `--live` for live.
  - Reconciles open positions against broker-resident protective stop orders (`stop` /
    `stop_limit`, including nested bracket `legs`) requiring >= 99.9% size coverage.
  - Uses Alpaca `/v2/clock` `timestamp` for `captured_at` (never fabricated if missing).
  - Emits `"news": None` (never fabricates macro/earnings/news freshness!).

Usage:
    APCA_API_KEY_ID=... APCA_API_SECRET_KEY=... python adapters/alpaca_readonly.py --out data/broker_context.json
    python adapters/alpaca_readonly.py --self-test
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
import pathlib
import sys
import time
from typing import Any
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from adapters._common import atomic_write_snapshot, build_honest_broker_snapshot, reconcile_stop_coverage

ALPACA_PAPER_BASE = "https://paper-api.alpaca.markets"
ALPACA_LIVE_BASE = "https://api.alpaca.markets"


def _alpaca_get(base_url: str, path: str, api_key: str, api_secret: str, *, timeout: float = 6.0) -> Any:
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}{path}",
        headers={
            "APCA-API-KEY-ID": api_key,
            "APCA-API-SECRET-KEY": api_secret,
            "Accept": "application/json",
            "User-Agent": "atlas-risk-guard-v2.5",
        },
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _flatten_open_orders(open_orders: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Flatten top-level open orders plus nested bracket legs."""
    flat: list[dict[str, Any]] = []
    for o in (open_orders or []):
        if not isinstance(o, dict):
            continue
        flat.append(o)
        legs = o.get("legs")
        if isinstance(legs, list):
            for leg in legs:
                if isinstance(leg, dict):
                    flat.append(leg)
    return flat


def _asset_class_from_alpaca(raw_cls: str, symbol: str) -> str:
    low = str(raw_cls or "").strip().lower()
    if "crypto" in low or "/" in symbol:
        return "crypto"
    if "option" in low:
        return "equity"
    return "equity"


def _norm_alpaca_symbol(symbol: str) -> str:
    s = str(symbol or "").strip().upper()
    if "/" in s:
        return s.split("/", 1)[0]
    return s


def build_context_snapshot(
    account_info: dict[str, Any],
    positions_raw: list[dict[str, Any]],
    open_orders: list[dict[str, Any]],
    *,
    clock_info: dict[str, Any] | None = None,
    extra_reference_prices: dict[str, float] | None = None,
) -> dict[str, Any]:
    """Pure, offline-testable reconciler converting Alpaca REST payloads to Atlas broker context."""
    captured_at: str | None = None
    if isinstance(clock_info, dict) and clock_info.get("timestamp"):
        captured_at = str(clock_info["timestamp"]).strip()

    currency = str(account_info.get("currency") or "USD").strip().upper()
    equity = float(account_info.get("equity") or account_info.get("portfolio_value") or 0.0)

    ref_prices: dict[str, float] = {}
    for k, v in (extra_reference_prices or {}).items():
        try:
            fv = float(v)
            if fv > 0:
                ref_prices[str(k).upper()] = fv
        except (TypeError, ValueError):
            pass

    orders_by_sym: dict[str, list[tuple[bool, float, float, bool]]] = {}
    active_statuses = {"new", "accepted", "held", "partially_filled", "pending_new", "replaced"}
    for o in _flatten_open_orders(open_orders):
        status_low = str(o.get("status") or "new").strip().lower()
        if status_low not in active_statuses:
            continue
        otype = str(o.get("type") or o.get("order_type") or "").strip().lower()
        if otype not in ("stop", "stop_limit"):
            continue
        sym_key = _norm_alpaca_symbol(str(o.get("symbol") or ""))
        if not sym_key:
            continue
        stop_px = float(o.get("stop_price") or 0.0)
        qty_total = float(o.get("qty") or 0.0)
        qty_filled = float(o.get("filled_qty") or 0.0)
        rem_qty = max(0.0, qty_total - qty_filled)
        side_low = str(o.get("side") or "").strip().lower()
        is_sell = side_low == "sell"
        orders_by_sym.setdefault(sym_key, []).append((is_sell, stop_px, rem_qty, False))

    rows: list[dict[str, Any]] = []
    for p in (positions_raw or []):
        if not isinstance(p, dict):
            continue
        raw_sym = str(p.get("symbol") or "").strip().upper()
        if not raw_sym:
            continue
        sym = _norm_alpaca_symbol(raw_sym)
        qty_signed = float(p.get("qty") or 0.0)
        side_str = str(p.get("side") or "").strip().lower()
        if side_str == "short" and qty_signed > 0:
            qty_signed = -qty_signed
        if abs(qty_signed) <= 1e-12:
            continue
        direction = "LONG" if qty_signed > 0 else "SHORT"
        mark_px = float(p.get("current_price") or p.get("avg_entry_price") or 0.0)
        if mark_px > 0:
            ref_prices[f"ALPACA:{sym}"] = mark_px
        net_notional = abs(float(p.get("market_value") or (abs(qty_signed) * mark_px)))
        asset_class = _asset_class_from_alpaca(str(p.get("asset_class") or ""), raw_sym)

        stop_px, cov_ratio = reconcile_stop_coverage(
            direction=direction,
            position_size=abs(qty_signed),
            mark_price=mark_px,
            stop_orders=orders_by_sym.get(sym, []),
        )
        rows.append(
            {
                "venue": "ALPACA",
                "symbol": raw_sym,
                "asset_class": asset_class,
                "direction": direction,
                "signed_quantity": qty_signed,
                "quantity": abs(qty_signed),
                "mark_price": mark_px,
                "net_notional": round(net_notional, 6),
                "exchange_stop_price": stop_px,
                "stop_coverage_ratio": cov_ratio,
            }
        )

    return build_honest_broker_snapshot(
        venue="ALPACA",
        captured_at=captured_at,
        equity=equity,
        currency=currency,
        positions=rows,
        reference_prices=ref_prices,
    )


def fetch_live_snapshot(base_url: str, api_key: str, api_secret: str) -> dict[str, Any]:
    clock_info = _alpaca_get(base_url, "/v2/clock", api_key, api_secret)
    account_info = _alpaca_get(base_url, "/v2/account", api_key, api_secret)
    positions_raw = _alpaca_get(base_url, "/v2/positions", api_key, api_secret)
    open_orders = _alpaca_get(base_url, "/v2/orders?status=open&nested=true", api_key, api_secret)
    return build_context_snapshot(account_info, positions_raw, open_orders, clock_info=clock_info)


def _run_self_test() -> int:
    now_iso = datetime.now(timezone.utc).isoformat()
    snap = build_context_snapshot(
        account_info={"equity": "25000.00", "currency": "USD"},
        positions_raw=[
            {"symbol": "NVDA", "asset_class": "us_equity", "qty": "10", "side": "long", "current_price": "140.00", "market_value": "1400.00"},
            {"symbol": "AAPL", "asset_class": "us_equity", "qty": "10", "side": "long", "current_price": "220.00", "market_value": "2200.00"},
        ],
        open_orders=[
            # Full bracket stop covering 10/10 NVDA
            {"symbol": "NVDA", "status": "accepted", "type": "limit", "side": "buy", "legs": [
                {"symbol": "NVDA", "status": "held", "type": "stop", "side": "sell", "qty": "10", "filled_qty": "0", "stop_price": "134.00"},
            ]},
            # Partial stop covering only 4/10 AAPL -> MUST emit exchange_stop_price=None (fail-closed!)
            {"symbol": "AAPL", "status": "new", "type": "stop", "side": "sell", "qty": "4", "filled_qty": "0", "stop_price": "210.00"},
        ],
        clock_info={"timestamp": now_iso},
    )
    rows = {r["symbol"]: r for r in snap["status"]["operator_summary"]["position_exposure"]["rows"]}
    assert snap["news"] is None
    assert snap["status"]["captured_at"] == now_iso
    assert rows["NVDA"]["exchange_stop_price"] == 134.0 and rows["NVDA"]["stop_coverage_ratio"] == 1.0
    assert rows["AAPL"]["exchange_stop_price"] is None and rows["AAPL"]["stop_coverage_ratio"] == 0.4
    assert snap["status"]["reference_prices"]["ALPACA:NVDA"] == 140.0
    print(json.dumps({"ok": True, "adapter": "alpaca_readonly", "nvda_stop": rows["NVDA"]["exchange_stop_price"], "aapl_partial_rejected": rows["AAPL"]["exchange_stop_price"] is None, "news": snap["news"]}))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Zero-dep read-only Alpaca Markets -> Atlas broker_context.json reconciler.")
    ap.add_argument("--out", default="data/broker_context.json")
    ap.add_argument("--live", action="store_true", help="Query live Alpaca API (default: Paper Trading API).")
    ap.add_argument("--interval", type=float, default=0.0, help="Poll interval seconds (0 = run once).")
    ap.add_argument("--self-test", action="store_true", help="Run offline reconciler self-test and exit.")
    args = ap.parse_args(argv)

    if args.self_test:
        return _run_self_test()

    api_key = os.environ.get("APCA_API_KEY_ID", "").strip()
    api_secret = os.environ.get("APCA_API_SECRET_KEY", "").strip()
    if not (api_key and api_secret):
        raise SystemExit("Set APCA_API_KEY_ID and APCA_API_SECRET_KEY (read-only/paper preferred).")
    base_url = ALPACA_LIVE_BASE if args.live else ALPACA_PAPER_BASE

    while True:
        snap = fetch_live_snapshot(base_url, api_key, api_secret)
        atomic_write_snapshot(args.out, snap)
        if args.interval <= 0:
            return 0
        time.sleep(args.interval)


if __name__ == "__main__":
    raise SystemExit(main())
