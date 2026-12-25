#!/usr/bin/env python3
"""Zero-key, read-only Hyperliquid on-chain state reconciler -> atomic `broker_context.json` (v2.1).

Queries Hyperliquid's public `/info` API (`clearinghouseState`, `frontendOpenOrders`, and `allMids`)
for any wallet address (ZERO private keys or API secrets required!), reconciles open perpetual
positions against actual exchange-resident trigger stop-loss orders WITH FULL QUANTITY COVERAGE
(`sum(stop.sz) >= abs(position.szi)` or `isPositionTpsl=True`), and writes an atomic JSON snapshot
directly consumable by `atlas-gate-server --context-file broker_context.json`.

IMPORTANT SECURITY HONESTY:
  - This adapter monitors ONLY on-chain Hyperliquid account state (`status`: equity, open positions,
    reconciled full-size exchange stops, and `reference_prices` from `allMids`/positions).
  - It NEVER fabricates a fresh `"news"` / macro / earnings timestamp (`"news": None`). Pair it with
    `--standalone-rules-only` (explicitly disabling macro/earnings/news) OR merge an external
    authoritative calendar/news feed before enabling Macro/Earnings/News layers.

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
        headers={"Content-Type": "application/json", "User-Agent": "atlas-risk-guard-v2.1"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def build_context_snapshot(
    clearinghouse_state: dict[str, Any],
    frontend_open_orders: list[dict[str, Any]],
    *,
    all_mids: dict[str, Any] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Reconcile Hyperliquid clearinghouse positions against live exchange trigger stop orders.

    Stop-loss coverage rule:
      - A position is considered protected (`exchange_stop_price != None`) ONLY if protective-side
        `reduceOnly` stop triggers cover >= 99.9% of `abs(szi)` (or carry `isPositionTpsl=True`).
      - Partial stop orders (e.g. 0.01 ETH stop on a 1.0 ETH position) intentionally emit
        `exchange_stop_price: None` and `stop_coverage_ratio < 1.0` so the gate Fails Closed.
      - `"news"` is emitted as `None` (unmonitored) — never fabricated with a synthetic timestamp.
    """
    now_dt = now or datetime.now(timezone.utc)
    ms_ts = clearinghouse_state.get("time")
    if isinstance(ms_ts, (int, float)) and ms_ts > 0:
        captured_at = datetime.fromtimestamp(ms_ts / 1000.0, tz=timezone.utc).isoformat()
    else:
        # Never invent a fresh timestamp when exchange timestamp is absent!
        captured_at = None

    # Index active reduce-only stop trigger orders per coin: (is_sell_stop, trig_px, sz, is_position_tpsl)
    stop_triggers: dict[str, list[tuple[bool, float, float, bool]]] = {}
    for ord_row in frontend_open_orders:
        if not isinstance(ord_row, dict):
            continue
        is_pos_tpsl = bool(ord_row.get("isPositionTpsl"))
        is_trigger = bool(ord_row.get("isTrigger")) or "stop" in str(ord_row.get("orderType") or "").lower()
        reduce_only = bool(ord_row.get("reduceOnly")) or is_pos_tpsl
        if not (is_trigger and reduce_only):
            continue
        coin = str(ord_row.get("coin") or "").strip().upper()
        try:
            trig_px = float(ord_row.get("triggerPx") or 0.0)
            sz = abs(float(ord_row.get("sz") or 0.0))
        except (TypeError, ValueError):
            continue
        if not coin or trig_px <= 0:
            continue
        if not is_pos_tpsl and sz <= 0:
            # Explicit non-position-tpsl order with missing/zero size provides zero verified coverage
            continue
        is_sell_stop = str(ord_row.get("side") or "").upper() in ("A", "SELL", "SHORT")
        stop_triggers.setdefault(coin, []).append((is_sell_stop, trig_px, sz, is_pos_tpsl))

    ref_prices: dict[str, float] = {}
    if isinstance(all_mids, dict):
        for coin_k, raw_mid in all_mids.items():
            try:
                mp = float(raw_mid)
            except (TypeError, ValueError):
                continue
            c_norm = str(coin_k or "").strip().upper()
            if c_norm and mp > 0:
                ref_prices[f"HYPERLIQUID:{c_norm}"] = round(mp, 6)
                ref_prices[c_norm] = round(mp, 6)

    margin_summary = clearinghouse_state.get("marginSummary") or clearinghouse_state.get("crossMarginSummary") or {}
    equity = float(margin_summary.get("accountValue") or 0.0)

    positions: list[dict[str, Any]] = []
    for item in (clearinghouse_state.get("assetPositions") or []):
        pos = item.get("position") if isinstance(item, dict) else None
        if not isinstance(pos, dict):
            continue
        coin = str(pos.get("coin") or "").strip().upper()
        szi = float(pos.get("szi") or 0.0)
        if not coin or abs(szi) == 0.0:
            continue
        pos_size = abs(szi)
        direction = "LONG" if szi > 0 else "SHORT"
        pos_val = abs(float(pos.get("positionValue") or 0.0))
        mark_px = (pos_val / pos_size) if pos_val > 0 else float(pos.get("entryPx") or 0.0)
        if mark_px > 0:
            ref_prices[f"HYPERLIQUID:{coin}"] = round(mark_px, 6)
            ref_prices[coin] = round(mark_px, 6)

        covered_sz = 0.0
        protective_prices: list[float] = []
        for is_sell_stop, trig_px, sz, is_pos_tpsl in stop_triggers.get(coin, []):
            is_protective = (direction == "LONG" and is_sell_stop and trig_px < mark_px) or (
                direction == "SHORT" and (not is_sell_stop) and trig_px > mark_px
            )
            if not is_protective:
                continue
            eff_sz = pos_size if (is_pos_tpsl and sz == 0.0) else sz
            covered_sz += eff_sz
            protective_prices.append(trig_px)

        coverage_ratio = min(1.0, covered_sz / pos_size) if pos_size > 0 else 0.0
        # Full position coverage required (>= 99.9%); conservative worst-case protective stop price recorded
        if protective_prices and covered_sz + 1e-9 >= pos_size * 0.999:
            matched_stop: float | None = min(protective_prices) if direction == "LONG" else max(protective_prices)
        else:
            matched_stop = None

        positions.append({
            "venue": "HYPERLIQUID",
            "symbol": coin,
            "direction": direction,
            "signed_quantity": str(szi),
            "mark_price": str(round(mark_px, 6)),
            "net_notional": str(round(pos_val, 4)),
            "exchange_stop_price": matched_stop,
            "stop_coverage_ratio": round(coverage_ratio, 4),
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
        },
        # Explicitly unmonitored: never fabricate a fresh checked_at or empty calendar/events!
        "news": None,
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
            {"position": {"coin": "BTC", "szi": "1.0", "entryPx": "94000.0", "positionValue": "94500.0"}},
            {"position": {"coin": "SOL", "szi": "-5.0", "entryPx": "200.0", "positionValue": "990.0"}},
        ],
    }
    sample_orders = [
        # ETH: full 1.0 coverage -> protected!
        {"coin": "ETH", "side": "A", "sz": "1.0", "isTrigger": True, "reduceOnly": True, "triggerPx": "3100.0"},
        # BTC: tiny partial 0.01 stop on 1.0 position -> MUST be rejected as unprotected!
        {"coin": "BTC", "side": "A", "sz": "0.01", "isTrigger": True, "reduceOnly": True, "triggerPx": "91000.0"},
        # SOL: missing stop entirely -> unprotected!
    ]
    snap = build_context_snapshot(sample_state, sample_orders, all_mids={"ETH": "3250.0", "ARB": "1.05"}, now=now)
    rows = snap["status"]["operator_summary"]["position_exposure"]["rows"]
    assert rows[0]["symbol"] == "ETH" and rows[0]["exchange_stop_price"] == 3100.0 and rows[0]["stop_coverage_ratio"] == 1.0
    assert rows[1]["symbol"] == "BTC" and rows[1]["exchange_stop_price"] is None and rows[1]["stop_coverage_ratio"] == 0.01
    assert rows[2]["symbol"] == "SOL" and rows[2]["exchange_stop_price"] is None and rows[2]["stop_coverage_ratio"] == 0.0
    assert snap["news"] is None, "Must never fabricate news freshness!"
    assert "catalyst_veto" not in snap["status"]
    assert snap["status"]["reference_prices"]["HYPERLIQUID:ARB"] == 1.05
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
    try:
        mids = _post_hl_info({"type": "allMids"})
    except Exception:
        mids = None
    snap = build_context_snapshot(
        state,
        orders if isinstance(orders, list) else [],
        all_mids=mids if isinstance(mids, dict) else None,
    )
    atomic_write_snapshot(pathlib.Path(args.out), snap)
    rows = snap["status"]["operator_summary"]["position_exposure"]["rows"]
    print(f"Wrote {len(rows)} reconciled Hyperliquid positions -> {args.out} (news=unmonitored/None)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
