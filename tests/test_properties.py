"""Property-based invariant tests (uses Hypothesis when installed; 200-trial deterministic stdlib fallback)."""
from __future__ import annotations

import pathlib
import random
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from atlas_risk_guard import GateConfig, PreTradeRiskGate, apply_exchange_rounding, compute_loss_projection

try:
    from hypothesis import given, settings, strategies as st  # type: ignore[import-not-found]
    HAS_HYPOTHESIS = True
except ImportError:
    HAS_HYPOTHESIS = False


def _check_rounding_invariants(raw_notional: float, entry: float, mult: float, min_not: float, step: float) -> None:
    eff_not, eff_qty, amp = apply_exchange_rounding(raw_notional, entry, mult, min_not, step)
    assert eff_not + 1e-9 >= raw_notional, f"Rounding decreased notional: {eff_not} < {raw_notional}"
    assert eff_not + 1e-9 >= min_not, f"Rounding violated min_notional: {eff_not} < {min_not}"
    assert amp + 1e-9 >= 1.0, f"Amplification < 1.0: {amp}"
    assert eff_qty is not None and eff_qty > 0


def _check_non_weakening_invariant(raw_notional: float, entry: float, cfg_step: float, req_step: float, cfg_min: float, req_min: float) -> None:
    lc_cfg_only = compute_loss_projection(
        raw_notional_quote=raw_notional, entry_price=entry, stop_pct=2.0, equity_base=10000.0,
        cfg_min_notional=cfg_min, cfg_step_size=cfg_step, estimated_fee_bps=0.0, estimated_slippage_bps=0.0,
    )
    lc_merged = compute_loss_projection(
        raw_notional_quote=raw_notional, entry_price=entry, stop_pct=2.0, equity_base=10000.0,
        cfg_min_notional=cfg_min, cfg_step_size=cfg_step,
        req_min_notional=req_min, req_step_size=req_step,
        estimated_fee_bps=0.0, estimated_slippage_bps=0.0,
    )
    assert lc_merged.effective_notional_quote + 1e-9 >= lc_cfg_only.effective_notional_quote, (
        f"Caller weakened configured filter! {lc_merged.effective_notional_quote} < {lc_cfg_only.effective_notional_quote}"
    )


def _check_fee_slippage_gap_monotonicity(raw_notional: float, stop_pct: float, fee_bps: float, slip_bps: float, gap_mult: float) -> None:
    base = compute_loss_projection(
        raw_notional_quote=raw_notional, entry_price=100.0, stop_pct=stop_pct, equity_base=10000.0,
        estimated_fee_bps=0.0, estimated_slippage_bps=0.0, gap_risk_multiplier=1.0,
    )
    buffered = compute_loss_projection(
        raw_notional_quote=raw_notional, entry_price=100.0, stop_pct=stop_pct, equity_base=10000.0,
        estimated_fee_bps=fee_bps, estimated_slippage_bps=slip_bps, gap_risk_multiplier=gap_mult,
    )
    assert (buffered.projected_loss_pct or 0.0) + 1e-9 >= (base.projected_loss_pct or 0.0)


class TestMathematicalProperties(unittest.TestCase):
    def test_property_rounding_monotonicity_and_non_weakening(self):
        rng = random.Random(20261225)
        for _ in range(250):
            raw_not = rng.uniform(5.0, 50000.0)
            entry = rng.uniform(0.5, 100000.0)
            mult = rng.choice([1.0, 2.0, 5.0, 10.0, 100.0])
            min_not = rng.uniform(5.0, 500.0)
            step = rng.choice([0.001, 0.01, 0.1, 1.0, 5.0, 10.0])
            _check_rounding_invariants(raw_not, entry, mult, min_not, step)
            _check_non_weakening_invariant(
                raw_not, entry, step, rng.choice([0.0001, 0.01, 0.5, 2.0, 25.0]),
                min_not, rng.uniform(1.0, 600.0),
            )
            _check_fee_slippage_gap_monotonicity(
                raw_not, rng.uniform(0.2, 8.0), rng.uniform(0.0, 50.0), rng.uniform(0.0, 50.0), rng.uniform(1.0, 2.0)
            )

    def test_property_splitting_orders_cannot_bypass_leverage_cap(self):
        """Splitting an over-leverage order into K small pieces must still be blocked once total leverage hits cap."""
        rng = random.Random(9901)
        for _ in range(20):
            equity = rng.uniform(1000.0, 50000.0)
            max_lev = rng.uniform(1.5, 4.0)
            chunks = rng.randint(4, 10)
            # Each chunk is sized so total chunks * chunk_notional = (max_lev + 0.8) * equity
            chunk_not = ((max_lev + 0.8) * equity) / chunks
            with tempfile.TemporaryDirectory() as td:
                gate = PreTradeRiskGate(
                    data_dir=td,
                    config=GateConfig.standalone_rules_only(
                        max_open_positions=chunks + 5,
                        max_other_sector_positions=chunks + 5,
                        max_total_leverage=max_lev,
                        max_single_order_equity_ratio=max_lev,
                        max_loss_per_trade_pct=50.0,
                        max_orders_per_minute=chunks + 5,
                        estimated_fee_bps=0.0,
                        estimated_slippage_bps=0.0,
                        max_price_deviation_pct=0.0,
                    ),
                    fsync_audit=False,
                    persist_state=False,
                )
                total_allowed_not = 0.0
                for k in range(chunks):
                    r = gate.evaluate({
                        "account_id": "split-prop",
                        "client_order_id": f"s-{k}",
                        "symbol": f"T{k}",
                        "side": "LONG",
                        "entry_price": 100.0,
                        "stop_price": 99.0,
                        "notional": chunk_not,
                        "equity": equity,
                        "open_positions": [],
                    })
                    if r["allow"]:
                        total_allowed_not += chunk_not
                self.assertLessEqual(
                    total_allowed_not / equity, max_lev + 1e-6,
                    f"Order splitting bypassed leverage cap: {total_allowed_not/equity:.4f} > {max_lev:.4f}",
                )


if HAS_HYPOTHESIS:
    class TestHypothesisProperties(unittest.TestCase):
        @settings(max_examples=150, deadline=None)
        @given(
            raw_not=st.floats(min_value=1.0, max_value=1e6, allow_nan=False, allow_infinity=False),
            entry=st.floats(min_value=0.01, max_value=1e5, allow_nan=False, allow_infinity=False),
            mult=st.sampled_from([1.0, 2.0, 5.0, 10.0, 100.0]),
            min_not=st.floats(min_value=1.0, max_value=1000.0, allow_nan=False, allow_infinity=False),
            step=st.floats(min_value=1e-4, max_value=50.0, allow_nan=False, allow_infinity=False),
        )
        def test_hypothesis_rounding_monotonic(self, raw_not, entry, mult, min_not, step):
            _check_rounding_invariants(raw_not, entry, mult, min_not, step)

        @settings(max_examples=150, deadline=None)
        @given(
            raw_not=st.floats(min_value=10.0, max_value=1e5, allow_nan=False, allow_infinity=False),
            entry=st.floats(min_value=1.0, max_value=1e4, allow_nan=False, allow_infinity=False),
            cfg_step=st.floats(min_value=1e-3, max_value=20.0, allow_nan=False, allow_infinity=False),
            req_step=st.floats(min_value=1e-4, max_value=20.0, allow_nan=False, allow_infinity=False),
            cfg_min=st.floats(min_value=1.0, max_value=500.0, allow_nan=False, allow_infinity=False),
            req_min=st.floats(min_value=1.0, max_value=500.0, allow_nan=False, allow_infinity=False),
        )
        def test_hypothesis_non_weakening(self, raw_not, entry, cfg_step, req_step, cfg_min, req_min):
            _check_non_weakening_invariant(raw_not, entry, cfg_step, req_step, cfg_min, req_min)


if __name__ == "__main__":
    unittest.main()
