#!/usr/bin/env python3
"""Read-only MetaTrader 5 (Forex / Gold CFD / Prop Firm FTMO / Topstep) reconciler -> atomic `broker_context.json`.

Security guarantees:
  - Calls ONLY read-only MT5 APIs (`account_info`, `positions_get`, `symbol_info`, `symbol_info_tick`).
  - Pure reconciliation logic (`build_context_snapshot`) has ZERO third-party dependencies and runs
    offline via `--self-test`.
  - Verifies native broker-side `pos.sl` on every open ticket (positive and in the protective direction
    relative to current mark price), extracts `account_info.currency` + `trade_contract_size` into
    `status.instrument_specs`, and emits `"news": None` (never fabricates macro/earnings/news freshness!).

Usage:
    python adapters/mt5_readonly.py --out data/broker_context.json
    python adapters/mt5_readonly.py --self-test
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
    captured_at: str | None,
    reference_prices_extra: dict[str, float] | None = None,
    fx_rates: dict[str, float] | None = None,
) -> dict[str, Any]:
    """Pure reconciler converting normalized MT5 position tickets to Atlas broker context."""
    ref_prices: dict[str, float] = dict(reference_prices_extra or {})
    instrument_specs: dict[str, dict[str, Any]] = {}
    positions: list[dict[str, Any]] = []

    for p in positions_raw:
        if not isinstance(p, dict):
            continue
        sym = str(p.get("symbol") or "").strip().upper()
        vol = abs(float(p.get("volume") or 0.0))
        if not sym or vol <= 0.0:
            continue
        # MT5 convention: type == 0 (POSITION_TYPE_BUY), type == 1 (POSITION_TYPE_SELL)
        raw_type = p.get("type")
        if isinstance(raw_type, int):
            direction = "LONG" if raw_type == 0 else "SHORT"
        else:
            direction = "LONG" if str(raw_type or "").upper() in ("BUY", "LONG", "0") else "SHORT"
        signed_qty = vol if direction == "LONG" else -vol
        contract_size = float(p.get("contract_size") or 100000.0)
        mark_px = float(p.get("price_current") or p.get("price_open") or 0.0)
        sl_px = float(p.get("sl") or 0.0)
        qccy = str(p.get("currency_profit") or currency).strip().upper()

        key = f"MT5:{sym}"
        if mark_px > 0:
            ref_prices[key] = round(mark_px, 8)
            ref_prices[sym] = round(mark_px, 8)
        instrument_specs[key] = {"contract_multiplier": contract_size, "quote_ccy": qccy}

        # MT5 `pos.sl` attaches to the full ticket volume when set
        cand_stops = [(direction == "LONG", sl_px, vol, True)] if sl_px > 0 else []
        matched_stop, cov_ratio = reconcile_stop_coverage(
            direction=direction,
            position_size=vol,
            mark_price=mark_px,
            stop_orders=cand_stops,
        )
        notional_quote = vol * contract_size * mark_px
        positions.append({
            "venue": "MT5",
            "symbol": sym,
            "ticket": p.get("ticket"),
            "direction": direction,
            "signed_quantity": str(signed_qty),
            "contract_multiplier": contract_size,
            "quote_ccy": qccy,
            "mark_price": str(round(mark_px, 8)),
            "net_notional": str(round(notional_quote, 4)),
            "exchange_stop_price": matched_stop,
            "stop_coverage_ratio": cov_ratio,
        })

    return build_honest_broker_snapshot(
        venue="MT5",
        captured_at=captured_at,
        equity=equity,
        currency=currency,
        positions=positions,
        reference_prices=ref_prices,
        instrument_specs=instrument_specs,
        fx_rates=fx_rates,
    )


def _fetch_live_mt5() -> dict[str, Any]:
    try:
        import MetaTrader5 as mt5  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError("Install optional `MetaTrader5` package on Windows to read live MT5 terminal state.") from exc

    if not mt5.initialize():
        raise RuntimeError(f"MT5 initialize() failed: {mt5.last_error()}")
    try:
        acct = mt5.account_info()
        if acct is None:
            raise RuntimeError("MT5 account_info() returned None")
        now_iso = datetime.now(timezone.utc).isoformat()
        pos_raw = []
        for p in (mt5.positions_get() or []):
            sinfo = mt5.symbol_info(p.symbol)
            pos_raw.append({
                "ticket": p.ticket,
                "symbol": p.symbol,
                "type": p.type,
                "volume": p.volume,
                "price_open": p.price_open,
                "price_current": p.price_current,
                "sl": p.sl,
                "contract_size": float(sinfo.trade_contract_size) if sinfo else 100000.0,
                "currency_profit": str(sinfo.currency_profit) if sinfo else str(acct.currency),
            })
        return build_context_snapshot(
            equity=float(acct.equity),
            currency=str(acct.currency or "USD"),
            positions_raw=pos_raw,
            captured_at=now_iso,
        )
    finally:
        mt5.shutdown()


def _self_test() -> None:
    now_iso = datetime.now(timezone.utc).isoformat()
    snap = build_context_snapshot(
        equity=100000.0,
        currency="USD",
        positions_raw=[
            {"ticket": 101, "symbol": "XAUUSD", "type": 0, "volume": 0.5, "price_current": 2650.0, "sl": 2620.0, "contract_size": 100.0, "currency_profit": "USD"},
            {"ticket": 102, "symbol": "EURUSD", "type": 1, "volume": 1.0, "price_current": 1.0800, "sl": 0.0, "contract_size": 100000.0, "currency_profit": "USD"},
        ],
        captured_at=now_iso,
    )
    rows = snap["status"]["operator_summary"]["position_exposure"]["rows"]
    assert rows[0]["symbol"] == "XAUUSD" and rows[0]["exchange_stop_price"] == 2620.0 and rows[0]["stop_coverage_ratio"] == 1.0
    assert rows[1]["symbol"] == "EURUSD" and rows[1]["exchange_stop_price"] is None and rows[1]["stop_coverage_ratio"] == 0.0
    assert snap["status"]["instrument_specs"]["MT5:XAUUSD"]["contract_multiplier"] == 100.0
    assert snap["news"] is None
    print("MT5_ADAPTER_SELF_TEST_OK:", json.dumps(rows))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only MetaTrader 5 reconciler (Forex/CFD/Prop Firm).")
    parser.add_argument("--out", default="data/broker_context.json")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)

    if args.self_test:
        _self_test()
        return 0
    snap = _fetch_live_mt5()
    atomic_write_snapshot(args.out, snap)
    print(f"Wrote MT5 read-only snapshot -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
