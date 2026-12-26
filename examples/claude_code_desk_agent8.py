#!/usr/bin/env python3
"""Drop-in Agent #8 Deterministic Hard Brake for Multi-Agent Claude Code / LLM Trading Desks.

Why this exists:
    Multi-agent LLM trading desks often place an LLM prompt ("Agent #04: Risk Manager")
    in front of another LLM ("Agent #05: Portfolio Manager") and test on paper money with
    20x leverage and zero slippage. Never use a probabilistic model as the brake for a
    probabilistic model.

    This zero-dependency example drops Atlas Risk Guard in as a non-LLM **Agent #8**
    right before the broker API using ``guard_tool_call`` and ``PreTradeRiskGate``:
      1. Blocks a paper-mode-style 20x altcoin perp order (1.5% stop + 35 bps slippage
         + 10 bps fee = ~39% single-trade equity loss).
      2. Blocks a hallucinated entry price even when the LLM forges a matching ``mark_price``.
      3. Allows a properly sized, slippage-buffered order and tracks a snapshot-gated
         ``FILLED_PENDING_SNAPSHOT`` reservation.
      4. Blocks a duplicate ``reduce_only`` exit retry so the desk cannot flip a long into
         an unprotected naked short.

Run (zero API keys, zero third-party packages):
    python examples/claude_code_desk_agent8.py
    python examples/claude_code_desk_agent8.py --self-test
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import pathlib
import sys
import tempfile
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from atlas_risk_guard import GateConfig, PreTradeRiskGate, guard_tool_call, verify_audit_chain


def run_agent8_demo(*, quiet: bool = False) -> dict[str, Any]:
    """Run the 4-scenario Agent #8 hard-brake verification against an untrusted LLM desk."""
    live_state: dict[str, Any] = {
        "equity": 1000.0,
        "positions": [],
        "reference_prices": {
            "BINANCE:ADA": 0.1303,
            "BINANCE:ENA": 0.6200,
        },
    }

    def authoritative_broker_snapshot() -> tuple[dict[str, Any], dict[str, Any]]:
        now = datetime.now(timezone.utc).isoformat()
        return (
            {
                "captured_at": now,
                "account_ccy": "USDT",
                "reference_prices": dict(live_state["reference_prices"]),
                "operator_summary": {
                    "account_balance": {"equity": live_state["equity"], "ccy": "USDT"},
                    "position_exposure": {"rows": list(live_state["positions"])},
                },
            },
            {},
        )

    broker_calls: list[dict[str, Any]] = []

    def mock_broker_place_order(order: dict[str, Any]) -> dict[str, Any]:
        broker_calls.append(dict(order))
        return {"status": "FILLED", "order_id": f"exch-{len(broker_calls):03d}"}

    with tempfile.TemporaryDirectory(prefix="atlas_agent8_") as td:
        gate = PreTradeRiskGate(
            data_dir=td,
            config=GateConfig.standalone_rules_only(
                mode="enforce",
                base_ccy="USDT",
                max_loss_per_trade_pct=1.0,
                estimated_fee_bps=10.0,          # 0.10% round-trip perp fee
                estimated_slippage_bps=35.0,     # 0.35% realistic altcoin perp stop slippage
                max_total_leverage=3.0,
                max_single_order_equity_ratio=1.5,
                max_price_deviation_pct=2.0,
                require_reference_price=True,
                trust_request_reference_price=False,
                max_daily_loss_pct=3.0,
                max_consecutive_losses=3,
                consecutive_loss_cooldown_minutes=60.0,
                enable_reservations=True,
                fsync_state=False,
            ),
            context_provider=authoritative_broker_snapshot,
            fsync_audit=False,
        )

        safe_place_order = guard_tool_call(
            gate,
            mock_broker_place_order,
            account_id="claude-desk",
            strategy_id="opus-pm-agent05",
            order_builder=lambda args, _kw: args[0],
        )

        # Scenario 1: Paper-mode 20x leverage + 1.5% stop on ADA/USDT (~39% single-trade equity loss!)
        s1 = safe_place_order(
            {
                "client_order_id": "desk-ada-20x-001",
                "venue": "BINANCE",
                "symbol": "ADA/USDT",
                "asset_class": "crypto",
                "side": "LONG",
                "entry_price": 0.1303,
                "stop_price": 0.1283455,  # 1.5% stop distance
                "notional": 20000.0,      # 20x on $1,000 equity
                "ccy": "USDT",
            }
        )
        assert s1["executed"] is False and s1["decision"] == "DENY"
        assert "TRADE_RISK_EXCEEDS_LIMIT" in s1["blocked_by"]
        assert "LEVERAGE_EXCEEDS_LIMIT" in s1["blocked_by"]

        # Scenario 2: Hallucinated entry price + forged mark_price on ENA/USDT
        s2 = safe_place_order(
            {
                "client_order_id": "desk-ena-hallucination-002",
                "venue": "BINANCE",
                "symbol": "ENA/USDT",
                "asset_class": "crypto",
                "side": "LONG",
                "entry_price": 0.7000,   # +12.9% above authoritative 0.6200 mark
                "mark_price": 0.7000,    # LLM tries to spoof reference price
                "stop_price": 0.6900,
                "notional": 400.0,
                "ccy": "USDT",
            }
        )
        assert s2["executed"] is False and s2["decision"] == "DENY"
        assert "PRICE_DEVIATION_EXCEEDS_LIMIT" in s2["blocked_by"]

        # Scenario 3: Properly sized, slippage-buffered ADA/USDT order (0.5x notional, ~0.975% worst loss <= 1.0%)
        s3 = safe_place_order(
            {
                "client_order_id": "desk-ada-sized-003",
                "venue": "BINANCE",
                "symbol": "ADA/USDT",
                "asset_class": "crypto",
                "side": "LONG",
                "entry_price": 0.1303,
                "stop_price": 0.1283455,  # 1.5% stop + 0.45% fee/slippage = 1.95% * $500 = $9.75 (0.975% <= 1.0%)
                "notional": 500.0,
                "ccy": "USDT",
            }
        )
        assert s3["executed"] is True and s3["decision"] == "ALLOW"
        assert len(broker_calls) == 1
        gate.confirm_reservation(s3["reservation_id"], account_id="claude-desk")

        # Simulate broker snapshot catching up with the filled ADA long (protected by an exchange stop)
        live_state["positions"] = [
            {
                "venue": "BINANCE",
                "symbol": "ADA/USDT",
                "asset_class": "crypto",
                "direction": "LONG",
                "quantity": 3837.0,
                "net_notional": 500.0,
                "mark_price": 0.1303,
                "exchange_stop_price": 0.1283455,
            }
        ]

        # Scenario 4: LLM retries reduce_only close twice before snapshot updates -> 2nd BLOCKED (no naked short!)
        s4_first = safe_place_order(
            {
                "client_order_id": "desk-ada-exit-004a",
                "venue": "BINANCE",
                "symbol": "ADA/USDT",
                "asset_class": "crypto",
                "side": "SHORT",
                "reduce_only": True,
                "quantity": 3837.0,
                "entry_price": 0.1303,
                "ccy": "USDT",
            }
        )
        s4_dup = safe_place_order(
            {
                "client_order_id": "desk-ada-exit-004b",
                "venue": "BINANCE",
                "symbol": "ADA/USDT",
                "asset_class": "crypto",
                "side": "SHORT",
                "reduce_only": True,
                "quantity": 3837.0,
                "entry_price": 0.1303,
                "ccy": "USDT",
            }
        )
        assert s4_first["executed"] is True and len(broker_calls) == 2
        assert s4_dup["executed"] is False and s4_dup["decision"] == "DENY"
        assert "REDUCE_ONLY_EXCEEDS_OPEN_POSITION" in s4_dup["blocked_by"]

        audit_check = verify_audit_chain(gate.audit_path)
        assert audit_check["ok"] is True

        summary = {
            "ok": True,
            "broker_calls_executed": len(broker_calls),
            "scenario_1_20x_blocked": s1["blocked_by"],
            "scenario_2_hallucination_blocked": s2["blocked_by"],
            "scenario_3_sized_allowed": s3["executed"],
            "scenario_4_duplicate_exit_blocked": s4_dup["blocked_by"],
            "audit_verified": audit_check["ok"],
            "audit_records": audit_check["checked"],
        }
        if not quiet:
            print("=== Atlas Agent #8 Deterministic Hard Brake (Claude Code / LLM Desk Demo) ===")
            print(f"[1] 20x ADA perp (1.5% stop + 45bps fee/slippage): BLOCKED -> {s1['blocked_by']}")
            print(f"[2] Hallucinated ENA price + forged mark_price   : BLOCKED -> {s2['blocked_by']}")
            print(f"[3] Risk-sized ADA entry ($500, 0.975% max loss) : ALLOWED -> {s3['broker_result']}")
            print(f"[4] Duplicate reduce_only close retry            : BLOCKED -> {s4_dup['blocked_by']}")
            print(
                f"Audit Chain: VERIFIED ({audit_check['checked']} records) | "
                f"Broker Calls Executed: {len(broker_calls)}/5"
            )
        return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Drop-in Agent #8 Deterministic Hard Brake demo for multi-agent Claude Code / LLM trading desks."
    )
    parser.add_argument("--self-test", action="store_true", help="Run assertions and exit 0 on pass.")
    args = parser.parse_args(argv)
    result = run_agent8_demo(quiet=False)
    if args.self_test and not result["ok"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
