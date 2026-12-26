#!/usr/bin/env python3
"""Drop-in Prop Firm Challenge Risk Guard (FTMO / Topstep / Apex + MT5 Read-Only Snapshot).

Prop Firm evaluations disqualify funded/challenge accounts instantly on a single daily-loss or
trailing-drawdown breach. This module provides pre-calibrated `GateConfig` presets with conservative
hard buffers *inside* typical challenge limits:

  - `ftmo_100k`   : 3.5% hard daily-loss lock (inside 5% rule), 7.5% latched HWM halt (inside 10%),
                    0.75% max post-rounding single-trade risk, CET (UTC+1) daily rollover.
  - `topstep_50k` : 1.5% hard daily-loss lock (inside $1,000 / 2% limit), 3.0% latched HWM halt
                    (inside $2,000 / 4% trailing), 0.50% single-trade risk, CME UTC-6 17:00 rollover.
  - `apex_50k`    : 1.8% hard daily-loss lock, 3.5% latched HWM halt (inside $2,500 / 5% trailing),
                    0.50% single-trade risk, US Eastern UTC-5 18:00 rollover.

Pair with `adapters/mt5_readonly.py` (or `adapters/ibkr_readonly.py`) for live broker reconciliation.
NOTE: Always verify your specific firm's latest rulebook and adjust buffers accordingly.

Run self-test (zero API keys, zero third-party deps):
    python integrations/prop_firm_ftmo_guard.py --self-test
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import pathlib
import sys
import tempfile
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from atlas_risk_guard import GateConfig, PreTradeRiskGate

PROP_FIRM_PRESETS: dict[str, dict[str, Any]] = {
    "ftmo_100k": {
        "max_loss_per_trade_pct": 0.75,
        "max_daily_loss_pct": 3.5,
        "max_drawdown_pct": 7.5,
        "max_consecutive_losses": 3,
        "consecutive_loss_cooldown_minutes": 60.0,
        "max_open_positions": 3,
        "max_sector_positions": 2,
        "max_total_leverage": 3.0,
        "max_single_order_equity_ratio": 1.5,
        "max_price_deviation_pct": 1.5,
        "max_orders_per_minute": 4,
        "max_reduce_orders_per_minute": 20,
        "trading_day_utc_offset_hours": 1.0,
        "trading_day_rollover_hour": 0,
        "estimated_fee_bps": 4.0,
        "estimated_slippage_bps": 4.0,
        "gap_risk_multiplier": 1.15,
    },
    "topstep_50k": {
        "max_loss_per_trade_pct": 0.50,
        "max_daily_loss_pct": 1.5,
        "max_drawdown_pct": 3.0,
        "max_consecutive_losses": 3,
        "consecutive_loss_cooldown_minutes": 45.0,
        "max_open_positions": 2,
        "max_sector_positions": 2,
        "max_total_leverage": 2.5,
        "max_single_order_equity_ratio": 1.5,
        "max_price_deviation_pct": 1.0,
        "max_orders_per_minute": 4,
        "max_reduce_orders_per_minute": 20,
        "trading_day_utc_offset_hours": -6.0,
        "trading_day_rollover_hour": 17,
        "estimated_fee_bps": 3.0,
        "estimated_slippage_bps": 5.0,
        "gap_risk_multiplier": 1.20,
    },
    "apex_50k": {
        "max_loss_per_trade_pct": 0.50,
        "max_daily_loss_pct": 1.8,
        "max_drawdown_pct": 3.5,
        "max_consecutive_losses": 3,
        "consecutive_loss_cooldown_minutes": 45.0,
        "max_open_positions": 2,
        "max_sector_positions": 2,
        "max_total_leverage": 2.5,
        "max_single_order_equity_ratio": 1.5,
        "max_price_deviation_pct": 1.0,
        "max_orders_per_minute": 4,
        "max_reduce_orders_per_minute": 20,
        "trading_day_utc_offset_hours": -5.0,
        "trading_day_rollover_hour": 18,
        "estimated_fee_bps": 3.0,
        "estimated_slippage_bps": 5.0,
        "gap_risk_multiplier": 1.20,
    },
}


def build_prop_firm_config(
    preset: str = "ftmo_100k",
    *,
    mode: str = "enforce",
    base_ccy: str = "USD",
    standalone_rules_only: bool = True,
    **overrides: Any,
) -> GateConfig:
    """Build a hardened GateConfig tailored to a Prop Firm evaluation rulebook."""
    key = preset.strip().lower()
    if key not in PROP_FIRM_PRESETS:
        raise ValueError(f"Unknown prop firm preset {preset!r}; choose from {sorted(PROP_FIRM_PRESETS)}")
    params: dict[str, Any] = dict(PROP_FIRM_PRESETS[key])
    params["mode"] = mode
    params["base_ccy"] = base_ccy
    params.update(overrides)
    if standalone_rules_only:
        return GateConfig.standalone_rules_only(**params)
    return GateConfig(**params)


def _run_self_test() -> int:
    state = {
        "equity": 100000.0,
        "open_positions": [],
    }

    def mt5_snapshot() -> tuple[dict[str, Any], dict[str, Any]]:
        now = datetime.now(timezone.utc).isoformat()
        return (
            {
                "captured_at": now,
                "reference_prices": {"MT5:EURUSD": 1.0850},
                "operator_summary": {
                    "account_balance": {"equity": state["equity"], "currency": "USD"},
                    "position_exposure": {"rows": list(state["open_positions"])},
                },
            },
            {},
        )

    with tempfile.TemporaryDirectory() as td:
        cfg = build_prop_firm_config(
            "ftmo_100k",
            mode="enforce",
            instrument_specs={"MT5:EURUSD": {"contract_multiplier": 100000.0, "quote_ccy": "USD"}},
        )
        gate = PreTradeRiskGate(
            data_dir=td,
            config=cfg,
            context_provider=mt5_snapshot,
            fsync_audit=False,
        )

        # 1) Disciplined 0.5-lot EURUSD entry (~0.35% risk, well inside 0.75% cap) -> ALLOW
        entry = {
            "account_id": "ftmo-eval-1",
            "strategy_id": "london-breakout",
            "client_order_id": "ftmo-001",
            "venue": "MT5",
            "symbol": "EURUSD",
            "asset_class": "fx",
            "side": "LONG",
            "entry_price": 1.0850,
            "stop_price": 1.0785,
            "quantity": 0.5,
            "notional": 54250.0,
        }
        v_ok = gate.evaluate(entry)
        assert v_ok["allow"] is True, v_ok

        # Simulate open position now reflected in broker snapshot, and intraday equity drops -3.8%
        # (tripping Atlas 3.5% daily buffer BEFORE breaching FTMO's 5% disqualification line!)
        state["equity"] = 96200.0
        state["open_positions"] = [
            {
                "venue": "MT5",
                "symbol": "EURUSD",
                "asset_class": "fx",
                "direction": "LONG",
                "quantity": 0.5,
                "net_notional": 54250.0,
                "mark_price": 1.0820,
                "exchange_stop_price": 1.0785,
            }
        ]
        # Settle reservation once broker snapshot catches up
        gate.release_reservation(v_ok["reservation"]["reservation_id"], account_id="ftmo-eval-1")

        # 2) New entry blocked by gateway-computed daily loss limit (3.8% > 3.5%)
        v_halted = gate.evaluate({**entry, "client_order_id": "ftmo-002"})
        assert v_halted["allow"] is False
        assert "DAILY_LOSS_LIMIT_EXCEEDED" in v_halted["blocked_by"]

        # 3) Fake +50% outcome CANNOT unlock the latched daily-loss halt
        gate.record_trade_outcome("ftmo-eval-1", pnl_pct=+50.0, equity=96200.0)
        v_still_halted = gate.evaluate({**entry, "client_order_id": "ftmo-003"})
        assert v_still_halted["allow"] is False
        assert "DAILY_LOSS_LIMIT_EXCEEDED" in v_still_halted["blocked_by"]

        # 4) Legitimate reduce_only exit to close the 0.5-lot LONG STILL passes while halted!
        v_exit = gate.evaluate(
            {
                "account_id": "ftmo-eval-1",
                "strategy_id": "london-breakout",
                "client_order_id": "ftmo-exit-1",
                "venue": "MT5",
                "symbol": "EURUSD",
                "asset_class": "fx",
                "side": "SHORT",
                "reduce_only": True,
                "entry_price": 1.0820,
                "quantity": 0.5,
                "notional": 54100.0,
            }
        )
        assert v_exit["allow"] is True, v_exit

        # 5) Duplicate second reduce_only exit is BLOCKED (prevents flipping LONG into naked SHORT on MT5!)
        v_overclose = gate.evaluate(
            {
                "account_id": "ftmo-eval-1",
                "strategy_id": "london-breakout",
                "client_order_id": "ftmo-exit-2",
                "venue": "MT5",
                "symbol": "EURUSD",
                "asset_class": "fx",
                "side": "SHORT",
                "reduce_only": True,
                "entry_price": 1.0820,
                "quantity": 0.5,
                "notional": 54100.0,
            }
        )
        assert v_overclose["allow"] is False
        assert "REDUCE_ONLY_EXCEEDS_OPEN_POSITION" in v_overclose["blocked_by"]

        print(
            json.dumps(
                {
                    "ok": True,
                    "integration": "prop_firm_ftmo_guard",
                    "presets": sorted(PROP_FIRM_PRESETS),
                    "daily_halt_blocked_by": v_halted["blocked_by"],
                    "exit_allowed_while_halted": v_exit["allow"],
                    "overclose_blocked_by": v_overclose["blocked_by"],
                },
                ensure_ascii=False,
            )
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Atlas Prop Firm (FTMO / Topstep / Apex) pre-trade risk presets.")
    parser.add_argument("--self-test", action="store_true", help="Run offline self-test and exit")
    args = parser.parse_args(argv)
    if args.self_test:
        return _run_self_test()
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
