#!/usr/bin/env python3
"""Zero-dependency reproducible latency & throughput benchmark for Atlas Risk Guard v2.0."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import os
import pathlib
import platform
import sys
import tempfile
import threading
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from atlas_risk_guard import GateConfig, PreTradeRiskGate, create_production_server, verify_audit_chain


def _pct(vals: list[float], p: float) -> float:
    if not vals:
        return 0.0
    return vals[min(len(vals) - 1, max(0, int(round((p / 100.0) * (len(vals) - 1)))))]


def _summarize(lat_ms: list[float], elapsed_s: float) -> dict[str, float]:
    s = sorted(lat_ms)
    return {
        "count": len(s),
        "ops_per_sec": round(len(s) / elapsed_s, 1) if elapsed_s > 0 else 0.0,
        "p50_ms": round(_pct(s, 50.0), 3),
        "p95_ms": round(_pct(s, 95.0), 3),
        "p99_ms": round(_pct(s, 99.0), 3),
        "max_ms": round(s[-1], 3) if s else 0.0,
    }


def _ctx():
    now = datetime.now(timezone.utc).isoformat()
    return (
        {
            "captured_at": now,
            "reference_prices": {"BINANCE:BTC": 94000.0, "BTC": 94000.0},
            "operator_summary": {"position_exposure": {"rows": []}, "account_balance": {"equity": 10000.0}},
            "catalyst_veto": {"active": {}},
        },
        {"checked_at": now, "calendar": [], "events": []},
    )


def main() -> int:
    ap = argparse.ArgumentParser(description="Atlas Risk Guard v2.0 reproducible benchmark")
    ap.add_argument("--inproc", type=int, default=300)
    ap.add_argument("--http", type=int, default=100)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    sample = {
        "account_id": "bench", "strategy_id": "s1", "venue": "BINANCE", "symbol": "BTC/USDT",
        "asset_class": "crypto", "side": "LONG", "entry_price": 94000.0, "mark_price": 94000.0,
        "stop_price": 92000.0, "notional": 500.0,
    }

    with tempfile.TemporaryDirectory() as td:
        gate = PreTradeRiskGate(
            data_dir=td,
            config=GateConfig(max_orders_per_minute=0, enable_reservations=False),
            context_provider=_ctx,
            fsync_audit=True,
            persist_state=False,
        )
        lat_inproc, rule_lat = [], []
        t0 = time.perf_counter()
        for _ in range(args.inproc):
            ts = time.perf_counter()
            r = gate.evaluate(sample)
            lat_inproc.append((time.perf_counter() - ts) * 1000.0)
            rule_lat.append(float(r["latency_ms"]))
        inproc_res = _summarize(lat_inproc, time.perf_counter() - t0)
        inproc_res["rule_eval_p50_ms"] = round(_pct(sorted(rule_lat), 50.0), 3)
        assert verify_audit_chain(gate.audit_path)["ok"]

    with tempfile.TemporaryDirectory() as td:
        srv = create_production_server(
            host="127.0.0.1", port=0, data_dir=td,
            config=GateConfig(max_orders_per_minute=0, enable_reservations=False),
            context_provider=_ctx,
        )
        url = f"http://127.0.0.1:{srv.server_address[1]}/api/v1/pre-trade-check"
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        body = json.dumps(sample).encode("utf-8")

        def _hit(_: int) -> float:
            req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
            ts = time.perf_counter()
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                resp.read()
            return (time.perf_counter() - ts) * 1000.0

        try:
            t1 = time.perf_counter()
            lat_seq = [_hit(i) for i in range(args.http)]
            http_seq = _summarize(lat_seq, time.perf_counter() - t1)

            t2 = time.perf_counter()
            with ThreadPoolExecutor(max_workers=args.workers) as pool:
                lat_conc = list(pool.map(_hit, range(args.http)))
            http_conc = _summarize(lat_conc, time.perf_counter() - t2)
            assert verify_audit_chain(pathlib.Path(td) / "pre_trade_audit.jsonl")["ok"]
        finally:
            srv.shutdown()
            srv.server_close()

    report = {
        "env": {"python": platform.python_version(), "os": platform.system(), "cpus": os.cpu_count() or 1},
        "in_process_fsync": inproc_res,
        "http_sequential": http_seq,
        "http_concurrent": http_conc,
    }
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
