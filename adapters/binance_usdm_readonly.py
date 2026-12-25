#!/usr/bin/env python3
"""Zero-dependency, read-only Binance USD-M Futures reconciler -> atomic `broker_context.json`.

Security guarantees:
  - 100% Python stdlib (`hmac`, `hashlib`, `urllib`) — zero third-party packages.
  - Uses READ-ONLY API key only (`BINANCE_API_KEY` + `BINANCE_API_SECRET`, Enable Reading ONLY).
  - Reconciles open positions (`/fapi/v2/positionRisk`) against real exchange-resident stop orders
    (`/fapi/v1/openOrders`: `STOP_MARKET` / `STOP` with `closePosition=True` or `reduceOnly=True`)
    requiring >= 99.9% remaining quantity coverage (`origQty - executedQty`).
  - Uses exchange `/fapi/v1/time` `serverTime` for `captured_at` (never fabricated if missing).
  - Emits `"news": None` (never fabricates macro/earnings/news freshness!).

Usage:
    BINANCE_API_KEY=... BINANCE_API_SECRET=... python adapters/binance_usdm_readonly.py --out data/broker_context.json
    python adapters/binance_usdm_readonly.py --self-test
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import pathlib
import sys
import time
from typing import Any
import urllib.parse
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from adapters._common import atomic_write_snapshot, build_honest_broker_snapshot, reconcile_stop_coverage

BINANCE_FAPI_BASE = "https://fapi.binance.com"


def _norm_binance_symbol(raw: str) -> str:
    s = str(raw or "").strip().upper()
    for quote in ("USDT", "USDC", "BUSD", "FDUSD"):
        if s.endswith(quote) and len(s) > len(quote):
            return s[:-len(quote)]
    return s


def _signed_get(base_url: str, path: str, api_key: str, api_secret: str, *, timeout: float = 5.0) -> Any:
    params = {"timestamp": int(time.time() * 1000), "recvWindow": 5000}
    qs = urllib.parse.urlencode(params)
    sig = hmac.new(api_secret.encode("utf-8"), qs.encode("utf-8"), hashlib.sha256).hexdigest()
    url = f"{base_url.rstrip('/')}{path}?{qs}&signature={sig}"
    req = urllib.request.Request(
        url,
        headers={"X-MBX-APIKEY": api_key, "User-Agent": "atlas-risk-guard-v2.2"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _public_get(base_url: str, path: str, *, timeout: float = 5.0) -> Any:
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}{path}",
        headers={"User-Agent": "atlas-risk-guard-v2.2"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def build_context_snapshot(
    account_info: dict[str, Any],
    position_risk: list[dict[str, Any]],
    open_orders: list[dict[str, Any]],
    *,
    premium_index: list[dict[str, Any]] | None = None,
    server_time_ms: int | float | None = None,
    currency: str = "USDT",
) -> dict[str, Any]:
    """Pure, offline-testable reconciler converting Binance USD-M payloads to Atlas broker context."""
    ts_ms = server_time_ms or account_info.get("updateTime")
    if isinstance(ts_ms, (int, float)) and ts_ms > 0:
        captured_at: str | None = datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc).isoformat()
    else:
        captured_at = None

    ref_prices: dict[str, float] = {}
    for row in (premium_index or []):
        if not isinstance(row, dict):
            continue
        raw_sym = str(row.get("symbol") or "").strip().upper()
        try:
            mp = float(row.get("markPrice") or 0.0)
        except (TypeError, ValueError):
            continue
        if raw_sym and mp > 0:
            base = _norm_binance_symbol(raw_sym)
            ref_prices[f"BINANCE:{base}"] = round(mp, 8)
            ref_prices[base] = round(mp, 8)
            ref_prices[f"BINANCE:{raw_sym}"] = round(mp, 8)

    # Index protective stop orders per (raw_symbol, positionSide_or_BOTH)
    stops_by_sym: dict[str, list[tuple[bool, float, float, bool]]] = {}
    for ord_row in open_orders:
        if not isinstance(ord_row, dict):
            continue
        otype = str(ord_row.get("type") or ord_row.get("origType") or "").upper()
        if otype not in ("STOP_MARKET", "STOP"):
            continue
        close_pos = bool(ord_row.get("closePosition"))
        reduce_only = bool(ord_row.get("reduceOnly")) or close_pos
        if not reduce_only:
            continue
        raw_sym = str(ord_row.get("symbol") or "").strip().upper()
        try:
            trig_px = float(ord_row.get("stopPrice") or 0.0)
            orig_qty = float(ord_row.get("origQty") or 0.0)
            exec_qty = float(ord_row.get("executedQty") or 0.0)
            rem_qty = max(0.0, orig_qty - exec_qty)
        except (TypeError, ValueError):
            continue
        if not raw_sym or trig_px <= 0:
            continue
        is_sell = str(ord_row.get("side") or "").upper() == "SELL"
        stops_by_sym.setdefault(raw_sym, []).append((is_sell, trig_px, rem_qty, close_pos))

    equity = float(account_info.get("totalMarginBalance") or account_info.get("totalWalletBalance") or 0.0)
    positions: list[dict[str, Any]] = []
    for p in position_risk:
        if not isinstance(p, dict):
            continue
        raw_sym = str(p.get("symbol") or "").strip().upper()
        amt = float(p.get("positionAmt") or 0.0)
        if not raw_sym or abs(amt) == 0.0:
            continue
        base = _norm_binance_symbol(raw_sym)
        direction = "LONG" if amt > 0 else "SHORT"
        mark_px = float(p.get("markPrice") or p.get("entryPrice") or 0.0)
        notional = abs(float(p.get("notional") or (abs(amt) * mark_px)))
        if mark_px > 0:
            ref_prices[f"BINANCE:{base}"] = round(mark_px, 8)
            ref_prices[base] = round(mark_px, 8)

        matched_stop, cov_ratio = reconcile_stop_coverage(
            direction=direction,
            position_size=abs(amt),
            mark_price=mark_px,
            stop_orders=stops_by_sym.get(raw_sym, []),
        )
        positions.append({
            "venue": "BINANCE",
            "symbol": base,
            "raw_symbol": raw_sym,
            "direction": direction,
            "signed_quantity": str(amt),
            "mark_price": str(round(mark_px, 8)),
            "net_notional": str(round(notional, 4)),
            "exchange_stop_price": matched_stop,
            "stop_coverage_ratio": cov_ratio,
        })

    return build_honest_broker_snapshot(
        venue="BINANCE",
        captured_at=captured_at,
        equity=equity,
        currency=currency,
        positions=positions,
        reference_prices=ref_prices,
    )


def _self_test() -> None:
    now_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
    snap = build_context_snapshot(
        {"totalMarginBalance": "15000.0", "updateTime": now_ms},
        [
            {"symbol": "BTCUSDT", "positionAmt": "0.1", "markPrice": "94000.0", "notional": "9400.0"},
            {"symbol": "ETHUSDT", "positionAmt": "-2.0", "markPrice": "3200.0", "notional": "-6400.0"},
        ],
        [
            {"symbol": "BTCUSDT", "type": "STOP_MARKET", "side": "SELL", "closePosition": True, "stopPrice": "91000.0", "origQty": "0", "executedQty": "0"},
            {"symbol": "ETHUSDT", "type": "STOP_MARKET", "side": "BUY", "reduceOnly": True, "stopPrice": "3350.0", "origQty": "0.5", "executedQty": "0"},
        ],
        premium_index=[{"symbol": "SOLUSDT", "markPrice": "200.0"}],
        server_time_ms=now_ms,
    )
    rows = snap["status"]["operator_summary"]["position_exposure"]["rows"]
    assert rows[0]["symbol"] == "BTC" and rows[0]["exchange_stop_price"] == 91000.0 and rows[0]["stop_coverage_ratio"] == 1.0
    assert rows[1]["symbol"] == "ETH" and rows[1]["exchange_stop_price"] is None and rows[1]["stop_coverage_ratio"] == 0.25
    assert snap["news"] is None
    assert snap["status"]["reference_prices"]["BINANCE:SOL"] == 200.0
    print("BINANCE_USDM_ADAPTER_SELF_TEST_OK:", json.dumps(rows))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Zero-dep read-only Binance USD-M Futures reconciler.")
    parser.add_argument("--base-url", default=os.environ.get("BINANCE_FAPI_BASE", BINANCE_FAPI_BASE))
    parser.add_argument("--out", default="data/broker_context.json")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)

    if args.self_test:
        _self_test()
        return 0
    key = os.environ.get("BINANCE_API_KEY", "").strip()
    secret = os.environ.get("BINANCE_API_SECRET", "").strip()
    if not key or not secret:
        print("ERROR: set read-only BINANCE_API_KEY and BINANCE_API_SECRET (or pass --self-test)", file=sys.stderr)
        return 2

    srv_time = _public_get(args.base_url, "/fapi/v1/time")
    premium = _public_get(args.base_url, "/fapi/v1/premiumIndex")
    account = _signed_get(args.base_url, "/fapi/v2/account", key, secret)
    positions = _signed_get(args.base_url, "/fapi/v2/positionRisk", key, secret)
    orders = _signed_get(args.base_url, "/fapi/v1/openOrders", key, secret)
    snap = build_context_snapshot(
        account,
        positions if isinstance(positions, list) else [],
        orders if isinstance(orders, list) else [],
        premium_index=premium if isinstance(premium, list) else [],
        server_time_ms=srv_time.get("serverTime") if isinstance(srv_time, dict) else None,
    )
    atomic_write_snapshot(args.out, snap)
    print(f"Wrote Binance USD-M snapshot ({len(snap['status']['operator_summary']['position_exposure']['rows'])} positions) -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
