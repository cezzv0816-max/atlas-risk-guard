#!/usr/bin/env python3
"""Zero-key, read-only Hyperliquid on-chain state reconciler -> atomic `broker_context.json`.

Queries Hyperliquid's public `/info` API (`clearinghouseState` + `frontendOpenOrders`) for any
wallet address (ZERO private keys or API secrets required!), reconciles open perpetual positions
against actual exchange-resident trigger stop-loss orders, and writes an atomic JSON snapshot
directly consumable by `atlas-gate-server --context-file broker_context.json`.

Usage:
    python examples/hyperliquid_readonly_adapter.py --address 0xYourAddress --out data/broker_context.json
    python examples/hyperliquid_readonly_adapter.py --self-test   # offline parser verification (no network)
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
import pathlib
import sys
import tempfile
from typing import Any
import urllib.request

HYPERLIQUID_INFO_URL = "https://api.hyperliquid.xyz/info"


def _post_hl_info(payload: dict[str, Any], *, timeout: float = 5.0) -> Any:
    req = urllib.request.Request(
        HYPERLIQUID_INFO_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "atlas-risk-guard-v2"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def build_context_snapshot(
    clearinghouse_state: dict[str, Any],
    frontend_open_orders: list[dict[str, Any]],
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Reconcile Hyperliquid clearinghouse positions against live exchange trigger stop orders."""
    now_dt = now or datetime.now(timezone.utc)
    ms_ts = clearinghouse_state.get("time")
    if isinstance(ms_ts, (int, float)) and ms_ts > 0:
        captured_at = datetime.fromtimestamp(ms_ts / 1000.0, tz=timezone.utc).isoformat()
    else:
        captured_at = now_dt.isoformat()

    # Index active reduce-only stop trigger orders per coin
    stop_triggers: dict[str, list[tuple[bool, float]]] = {}
    for ord_row in frontend_open_orders:
        if not isinstance(ord_row, dict):
            continue
        is_trigger = bool(ord_row.get("isTrigger")) or "stop" in str(ord_row.get("orderType") or "").lower()
        reduce_only = bool(ord_row.get("reduceOnly")) or bool(ord_row.get("isPositionTpsl"))
        if not (is_trigger and reduce_only):
            continue
        coin = str(ord_row.get("coin") or "").strip().upper()
        try:
            trig_px = float(ord_row.get("triggerPx") or 0.0)
        except (TypeError, ValueError):
            continue
        if coin and trig_px > 0:
            # side == "A" (sell) closes a LONG; side == "B" (buy) closes a SHORT
            is_sell_stop = str(ord_row.get("side") or "").upper() in ("A", "SELL", "SHORT")
            stop_triggers.setdefault(coin, []).append((is_sell_stop, trig_px))

    margin_summary = clearinghouse_state.get("marginSummary") or clearinghouse_state.get("crossMarginSummary") or {}
    equity = float(margin_summary.get("accountValue") or 0.0)

    positions: list[dict[str, Any]] = []
    ref_prices: dict[str, float] = {}
    for item in (clearinghouse_state.get("assetPositions") or []):
        pos = item.get("position") if isinstance(item, dict) else None
        if not isinstance(pos, dict):
            continue
        coin = str(pos.get("coin") or "").strip().upper()
        szi = float(pos.get("szi") or 0.0)
        if not coin or abs(szi) == 0.0:
            continue
        direction = "LONG" if szi > 0 else "SHORT"
        pos_val = abs(float(pos.get("positionValue") or 0.0))
        mark_px = (pos_val / abs(szi)) if pos_val > 0 else float(pos.get("entryPx") or 0.0)
        if mark_px > 0:
            ref_prices[f"HYPERLIQUID:{coin}"] = round(mark_px, 6)
            ref_prices[coin] = round(mark_px, 6)

        # Match a genuine exchange-resident stop trigger in the closing direction
        matched_stop: float | None = None
        for is_sell_stop, trig_px in stop_triggers.get(coin, []):
            if direction == "LONG" and is_sell_stop and trig_px < mark_px:
                matched_stop = trig_px if matched_stop is None else max(matched_stop, trig_px)
            elif direction == "SHORT" and (not is_sell_stop) and trig_px > mark_px:
                matched_stop = trig_px if matched_stop is None else min(matched_stop, trig_px)

        positions.append({
            "venue": "HYPERLIQUID",
            "symbol": coin,
            "direction": direction,
            "signed_quantity": str(szi),
            "mark_price": str(round(mark_px, 6)),
            "net_notional": str(round(pos_val, 4)),
            "exchange_stop_price": matched_stop,
        })

    return {
        "status": {
            "schema": "atlas_broker_context_v2",
            "venue": "HYPERLIQUID",
            "captured_at": captured_at,
            "reference_prices": ref_prices,
            "operator_summary": {
                "account_balance": {"equity": round(equity, 4), "currency": "USDC"},
                "position_exposure": {"status": "COMPLETE", "position_count": len(positions), "rows": positions},
            },
            "catalyst_veto": {"active": {}},
        },
        "news": {
            "checked_at": now_dt.isoformat(),
            "calendar": [],
            "events": [],
        },
    }


def atomic_write_snapshot(path: pathlib.Path, snapshot: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    body = json.dumps(snapshot, ensure_ascii=False, indent=2).encode("utf-8") + b"\n"
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".hl-ctx-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(body)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, str(path))
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _self_test() -> None:
    now = datetime.now(timezone.utc)
    sample_state = {
        "time": int(now.timestamp() * 1000),
        "marginSummary": {"accountValue": "10000.0"},
        "assetPositions": [
            {"position": {"coin": "ETH", "szi": "1.0", "entryPx": "3200.0", "positionValue": "3250.0"}},
            {"position": {"coin": "SOL", "szi": "-5.0", "entryPx": "200.0", "positionValue": "990.0"}},
        ],
    }
    sample_orders = [
        {"coin": "ETH", "side": "A", "isTrigger": True, "reduceOnly": True, "triggerPx": "3100.0"},
        # SOL intentionally missing a stop trigger!
    ]
    snap = build_context_snapshot(sample_state, sample_orders, now=now)
    rows = snap["status"]["operator_summary"]["position_exposure"]["rows"]
    assert rows[0]["symbol"] == "ETH" and rows[0]["exchange_stop_price"] == 3100.0
    assert rows[1]["symbol"] == "SOL" and rows[1]["exchange_stop_price"] is None
    print("HYPERLIQUID_ADAPTER_SELF_TEST_OK:", json.dumps(rows))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only Hyperliquid state reconciler for atlas-gate-server.")
    parser.add_argument("--address", default="", help="0x Hyperliquid wallet address (public read-only, zero keys)")
    parser.add_argument("--out", default="data/broker_context.json", help="Output atomic JSON snapshot path")
    parser.add_argument("--self-test", action="store_true", help="Run offline reconciler self-test")
    args = parser.parse_args(argv)

    if args.self_test:
        _self_test()
        return 0
    if not args.address.startswith("0x"):
        print("ERROR: pass --address 0x... (or --self-test)", file=sys.stderr)
        return 2

    state = _post_hl_info({"type": "clearinghouseState", "user": args.address})
    orders = _post_hl_info({"type": "frontendOpenOrders", "user": args.address})
    snap = build_context_snapshot(state, orders if isinstance(orders, list) else [])
    atomic_write_snapshot(pathlib.Path(args.out), snap)
    rows = snap["status"]["operator_summary"]["position_exposure"]["rows"]
    print(f"Wrote {len(rows)} reconciled Hyperliquid positions -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
