#!/usr/bin/env python3
"""Zero-dependency, read-only Bybit V5 Unified Trading Account reconciler -> atomic `broker_context.json`.

Security guarantees:
  - 100% Python stdlib (`hmac`, `hashlib`, `urllib`) — zero third-party packages.
  - Uses READ-ONLY API key (`BYBIT_API_KEY` + `BYBIT_API_SECRET`, Read-Only permissions ONLY).
  - Reconciles linear perpetual positions (`/v5/position/list`) against BOTH position-attached `stopLoss`
    (full-position coverage) AND open conditional `reduceOnly` stop orders (`/v5/order/realtime`) with
    >= 99.9% quantity coverage.
  - Uses exchange response `time` for `captured_at` and emits `"news": None` (never fabricated).

Usage:
    BYBIT_API_KEY=... BYBIT_API_SECRET=... python adapters/bybit_v5_readonly.py --out data/broker_context.json
    python adapters/bybit_v5_readonly.py --self-test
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

BYBIT_API_BASE = "https://api.bybit.com"


def _norm_bybit_symbol(raw: str) -> str:
    s = str(raw or "").strip().upper()
    for quote in ("USDT", "USDC", "PERP"):
        if s.endswith(quote) and len(s) > len(quote):
            return s[:-len(quote)]
    return s


def _signed_get(base_url: str, path: str, params: dict[str, Any], api_key: str, api_secret: str, *, timeout: float = 5.0) -> Any:
    ts = str(int(time.time() * 1000))
    recv = "5000"
    qs = urllib.parse.urlencode(params)
    prehash = f"{ts}{api_key}{recv}{qs}"
    sig = hmac.new(api_secret.encode("utf-8"), prehash.encode("utf-8"), hashlib.sha256).hexdigest()
    url = f"{base_url.rstrip('/')}{path}" + (f"?{qs}" if qs else "")
    req = urllib.request.Request(
        url,
        headers={
            "X-BAPI-API-KEY": api_key,
            "X-BAPI-TIMESTAMP": ts,
            "X-BAPI-RECV-WINDOW": recv,
            "X-BAPI-SIGN": sig,
            "User-Agent": "atlas-risk-guard-v2.2",
        },
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def build_context_snapshot(
    wallet_resp: dict[str, Any],
    positions_resp: dict[str, Any],
    open_orders_resp: dict[str, Any],
    *,
    tickers_resp: dict[str, Any] | None = None,
    currency: str = "USDT",
) -> dict[str, Any]:
    """Pure, offline-testable reconciler converting Bybit V5 payloads to Atlas broker context."""
    ts_ms = positions_resp.get("time") or wallet_resp.get("time")
    if isinstance(ts_ms, (int, float)) and ts_ms > 0:
        captured_at: str | None = datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc).isoformat()
    else:
        captured_at = None

    ref_prices: dict[str, float] = {}
    for row in ((tickers_resp or {}).get("result") or {}).get("list") or []:
        if not isinstance(row, dict):
            continue
        raw_sym = str(row.get("symbol") or "").strip().upper()
        try:
            mp = float(row.get("markPrice") or row.get("lastPrice") or 0.0)
        except (TypeError, ValueError):
            continue
        if raw_sym and mp > 0:
            base = _norm_bybit_symbol(raw_sym)
            ref_prices[f"BYBIT:{base}"] = round(mp, 8)
            ref_prices[base] = round(mp, 8)

    # Index conditional / stop reduce-only orders per raw symbol
    stops_by_sym: dict[str, list[tuple[bool, float, float, bool]]] = {}
    for ord_row in (open_orders_resp.get("result") or {}).get("list") or []:
        if not isinstance(ord_row, dict):
            continue
        stop_type = str(ord_row.get("stopOrderType") or "").lower()
        is_stop = ("stop" in stop_type) or bool(ord_row.get("triggerPrice"))
        reduce_only = bool(ord_row.get("reduceOnly")) or bool(ord_row.get("closeOnTrigger"))
        if not (is_stop and reduce_only):
            continue
        raw_sym = str(ord_row.get("symbol") or "").strip().upper()
        try:
            trig_px = float(ord_row.get("triggerPrice") or 0.0)
            rem_qty = float(ord_row.get("leavesQty") or ord_row.get("qty") or 0.0)
        except (TypeError, ValueError):
            continue
        if not raw_sym or trig_px <= 0:
            continue
        is_sell = str(ord_row.get("side") or "").upper() == "SELL"
        stops_by_sym.setdefault(raw_sym, []).append((is_sell, trig_px, rem_qty, False))

    acct_list = (wallet_resp.get("result") or {}).get("list") or []
    equity = float((acct_list[0] if acct_list else {}).get("totalEquity") or 0.0)

    positions: list[dict[str, Any]] = []
    for p in (positions_resp.get("result") or {}).get("list") or []:
        if not isinstance(p, dict):
            continue
        raw_sym = str(p.get("symbol") or "").strip().upper()
        sz = abs(float(p.get("size") or 0.0))
        side_raw = str(p.get("side") or "").upper()
        if not raw_sym or sz <= 0.0 or side_raw not in ("BUY", "SELL"):
            continue
        base = _norm_bybit_symbol(raw_sym)
        direction = "LONG" if side_raw == "BUY" else "SHORT"
        signed_qty = sz if direction == "LONG" else -sz
        mark_px = float(p.get("markPrice") or p.get("avgPrice") or 0.0)
        notional = abs(float(p.get("positionValue") or (sz * mark_px)))
        if mark_px > 0:
            ref_prices[f"BYBIT:{base}"] = round(mark_px, 8)
            ref_prices[base] = round(mark_px, 8)

        cand_stops = list(stops_by_sym.get(raw_sym, []))
        # Bybit full-position native `stopLoss` on the position object (tpslMode == "Full")
        try:
            pos_sl = float(p.get("stopLoss") or 0.0)
        except (TypeError, ValueError):
            pos_sl = 0.0
        if pos_sl > 0 and str(p.get("tpslMode") or "Full").lower() == "full":
            cand_stops.append((direction == "LONG", pos_sl, sz, True))

        matched_stop, cov_ratio = reconcile_stop_coverage(
            direction=direction,
            position_size=sz,
            mark_price=mark_px,
            stop_orders=cand_stops,
        )
        positions.append({
            "venue": "BYBIT",
            "symbol": base,
            "raw_symbol": raw_sym,
            "direction": direction,
            "signed_quantity": str(signed_qty),
            "mark_price": str(round(mark_px, 8)),
            "net_notional": str(round(notional, 4)),
            "exchange_stop_price": matched_stop,
            "stop_coverage_ratio": cov_ratio,
        })

    return build_honest_broker_snapshot(
        venue="BYBIT",
        captured_at=captured_at,
        equity=equity,
        currency=currency,
        positions=positions,
        reference_prices=ref_prices,
    )


def _self_test() -> None:
    now_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
    snap = build_context_snapshot(
        {"time": now_ms, "result": {"list": [{"totalEquity": "20000.0"}]}},
        {
            "time": now_ms,
            "result": {
                "list": [
                    {"symbol": "BTCUSDT", "side": "Buy", "size": "0.2", "markPrice": "94000", "positionValue": "18800", "stopLoss": "91000", "tpslMode": "Full"},
                    {"symbol": "SOLUSDT", "side": "Sell", "size": "10", "markPrice": "200", "positionValue": "2000", "stopLoss": "", "tpslMode": "Partial"},
                ]
            },
        },
        {
            "time": now_ms,
            "result": {
                "list": [
                    {"symbol": "SOLUSDT", "side": "Buy", "stopOrderType": "StopLoss", "reduceOnly": True, "triggerPrice": "210", "leavesQty": "2"},
                ]
            },
        },
        tickers_resp={"result": {"list": [{"symbol": "ETHUSDT", "markPrice": "3200"}]}},
    )
    rows = snap["status"]["operator_summary"]["position_exposure"]["rows"]
    assert rows[0]["symbol"] == "BTC" and rows[0]["exchange_stop_price"] == 91000.0 and rows[0]["stop_coverage_ratio"] == 1.0
    assert rows[1]["symbol"] == "SOL" and rows[1]["exchange_stop_price"] is None and rows[1]["stop_coverage_ratio"] == 0.2
    assert snap["news"] is None
    assert snap["status"]["reference_prices"]["BYBIT:ETH"] == 3200.0
    print("BYBIT_V5_ADAPTER_SELF_TEST_OK:", json.dumps(rows))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Zero-dep read-only Bybit V5 UTA reconciler.")
    parser.add_argument("--base-url", default=os.environ.get("BYBIT_API_BASE", BYBIT_API_BASE))
    parser.add_argument("--settle-coin", default="USDT")
    parser.add_argument("--out", default="data/broker_context.json")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)

    if args.self_test:
        _self_test()
        return 0
    key = os.environ.get("BYBIT_API_KEY", "").strip()
    secret = os.environ.get("BYBIT_API_SECRET", "").strip()
    if not key or not secret:
        print("ERROR: set read-only BYBIT_API_KEY and BYBIT_API_SECRET (or pass --self-test)", file=sys.stderr)
        return 2

    wallet = _signed_get(args.base_url, "/v5/account/wallet-balance", {"accountType": "UNIFIED"}, key, secret)
    positions = _signed_get(args.base_url, "/v5/position/list", {"category": "linear", "settleCoin": args.settle_coin}, key, secret)
    orders = _signed_get(args.base_url, "/v5/order/realtime", {"category": "linear", "settleCoin": args.settle_coin}, key, secret)
    snap = build_context_snapshot(wallet, positions, orders, currency=args.settle_coin)
    atomic_write_snapshot(args.out, snap)
    print(f"Wrote Bybit V5 snapshot ({len(snap['status']['operator_summary']['position_exposure']['rows'])} positions) -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
