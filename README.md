# Atlas Risk Guard (`v2.0.0`)

**Zero-dependency, Fail-Closed local pre-trade risk firewall SDK for Python trading systems and autonomous agents** (Python 3.10+ stdlib only, `dependencies = []`, MIT).

[简体中文](./README_ZH.md) · [Architecture](./ARCHITECTURE.md) · [Security & Threat Model](./SECURITY.md) · [Changelog](./CHANGELOG.md)

> **What it is**: An embeddable, deterministic **pre-trade check & in-flight quota reservation engine** that sits in front of order submission (in-process or over authenticated loopback HTTP). Designed under the assumption that **strategy / LLM code is untrusted**: missing inputs, stale/undated snapshots, corrupted configs, and concurrent bursts all fail closed. **Not** a trading strategy, **not** an OMS replacement, and **not** a profitability tool.

---

## 20-Line Quickstart (In-Process, Zero Socket Overhead)

```python
from atlas_risk_guard import GateConfig, PreTradeRiskGate

gate = PreTradeRiskGate(
    data_dir="data",
    config=GateConfig.standalone_rules_only(mode="enforce", max_loss_per_trade_pct=1.0),
)

verdict = gate.evaluate({
    "account_id": "main", "strategy_id": "trend-4h", "client_order_id": "ord-001",
    "venue": "BINANCE", "symbol": "BTC/USDT", "asset_class": "crypto", "side": "LONG",
    "entry_price": 94200.0, "mark_price": 94150.0, "stop_price": 91400.0,
    "notional": 200.0, "equity": 1000.0, "ccy": "USD",
    "min_notional": 100.0, "step_size": 0.001, "open_positions": [],
})

if verdict["allow"]:
    resv_id = verdict["reservation"]["reservation_id"]
    # ... submit order to broker ...
    gate.confirm_reservation(resv_id, account_id="main")  # or release_reservation() on cancel/reject
```

Run standalone examples (zero external packages):
```bash
python examples/quickstart_inproc.py
python examples/ai_agent_guard.py
python examples/multi_market_futures_fx.py
python examples/hyperliquid_readonly_adapter.py --self-test
```

---

## Key Capabilities (`v2.0.0`)

### 1. Atomic In-Flight Quota Reservations (Eliminates Concurrent TOCTOU)
- `evaluate()` executes rule checks and quota reservation inside a single serialized lock (thread lock + timed cross-process OS file lock on both Windows `msvcrt` and POSIX `fcntl`).
- Every `ALLOW` reserves slot count, sector capacity, and gross notional for `reservation_ttl_seconds` (default `30s`). Subsequent concurrent evaluations immediately see `open_positions + active_reservations`.
- `client_order_id` provides idempotency: identical retries return `IDEMPOTENT_ALLOW` without double-counting; reusing an active ID with mismatched parameters denies with `DUPLICATE_CLIENT_ORDER_ID_CONFLICT`.

### 2. Pluggable 14-Rule Pipeline (`Rule` Protocol)
Every rule is an independent, unit-testable class in [`atlas_risk_guard/rules.py`](./atlas_risk_guard/rules.py). Register custom rules via `PreTradeRiskGate(extra_rules=[...])` or `gate.register_rule(...)`:

| # | Rule | Enforced Check | Primary Reason Codes |
|---:|---|---|---|
| 1 | `InputSchemaRule` | Explicit `(venue, symbol, asset_class)`, exchange filter & multiplier/notional consistency | `INVALID_SYMBOL_OR_SIDE`, `INVALID_EXCHANGE_FILTER`, `NOTIONAL_MULTIPLIER_MISMATCH` |
| 2 | `StopLossRule` | Mandatory positive structural stop-loss & direction sanity | `STOP_PRICE_MISSING`, `STOP_DIRECTION_INVALID` |
| 3 | `StopWidthCeilingRule` | Per-symbol / per-asset-class stop distance ceiling (`params_by` overridable) | `FINAL_STOP_DISTANCE_INVALID` |
| 4 | `PriceDeviationRule` | Anti-fat-finger check: `|entry - mark_price| / mark_price <= max_price_deviation_pct` | `PRICE_DEVIATION_EXCEEDS_LIMIT`, `REFERENCE_PRICE_MISSING_FAIL_CLOSED` |
| 5 | `MaxOrderNotionalRule` | Absolute (`max_single_order_notional`) & equity-ratio single-order notional caps | `SINGLE_ORDER_NOTIONAL_EXCEEDS_CAP`, `SINGLE_ORDER_EQUITY_RATIO_EXCEEDS_CAP` |
| 6 | `OrderRateLimitRule` | Per-`(account_id, strategy_id)` sliding 60s order rate limit (stops runaway AI loops) | `ORDER_RATE_LIMIT_EXCEEDED` |
| 7 | `AccountCircuitBreakerRule` | Daily loss cap (`max_daily_loss_pct`), HWM drawdown halt (`max_drawdown_pct`), consecutive-loss cooldown | `DAILY_LOSS_LIMIT_EXCEEDED`, `MAX_DRAWDOWN_HALT_ACTIVE`, `CONSECUTIVE_LOSS_COOLDOWN_ACTIVE` |
| 8 | `SingleTradeRiskBudgetRule` | Post-rounding (`step_size` / `min_notional`, non-weakening) + `contract_multiplier` + `fx_rate` + fee/slippage/gap buffer loss % | `TRADE_RISK_EXCEEDS_LIMIT`, `RISK_INPUT_MISSING_FAIL_CLOSED` |
| 9 | `AccountFreshnessAndCoverageRule` | Independent `status` timestamp freshness + positive/directional exchange stops on all open positions | `ACCOUNT_CONTEXT_STALE_FAIL_CLOSED`, `ACCOUNT_CONTEXT_TIMESTAMP_MISSING_FAIL_CLOSED`, `EXISTING_POSITION_UNPROTECTED` |
| 10 | `PortfolioExposureRule` | Total slots, configurable `sector_map` + `other` cap, and gross leverage across `open_positions + inflight_reservations` | `POSITION_SLOT_FULL`, `SECTOR_CORRELATION_CAP`, `LEVERAGE_EXCEEDS_LIMIT` |
| 11 | `MacroCalendarRule` | Word-boundary regex (`\bFOMC\|FED\|CPI\b`, never matches `FEDEX`) + independent `news` freshness | `FOMC_MACRO_BLACKOUT_ACTIVE`, `MACRO_CONTEXT_*_FAIL_CLOSED` |
| 12 | `EarningsGuardRule` | ±24h instrument-matched earnings blackout + independent `news` freshness | `EARNINGS_WINDOW_24H_PROTECTION`, `EARNINGS_CONTEXT_*_FAIL_CLOSED` |
| 13 | `NewsCatalystVetoRule` | 24h-freshness counter-news VETO with independent `status`/`news` freshness | `CATALYST_VETO_ACTIVE`, `NEWS_CONTEXT_*_FAIL_CLOSED` |
| 14 | `EntryPauseRule` | Atomic file-backed operational entry pause (`atlas-entry-pause on/off`); exits stay unaffected | `ENTRY_PAUSE_ACTIVE`, `ENTRY_PAUSE_FILE_INVALID` |

### 3. Clean Authenticated Production Server (`atlas-gate-server`)
```bash
# Full 8-layer mode fed by a real broker reconciler (see examples/hyperliquid_readonly_adapter.py):
ATLAS_API_TOKEN="<strong-random-secret>" atlas-gate-server --context-file data/broker_context.json

# Or standalone rules-only mode (macro/earnings/news explicitly DISABLED_BY_CONFIG):
ATLAS_API_TOKEN="<strong-random-secret>" atlas-gate-server --standalone-rules-only
```
Endpoints: `POST /api/v1/pre-trade-check`, `GET /api/v1/reservations`, `POST /api/v1/reservations/{id}/{confirm,release}`, `POST /api/v1/account-state/outcome`, `GET /api/v1/pre-trade-check/{history,verify,report}`, `GET /api/v1/entry-pause` (read-only by default), `GET/POST /api/v1/preflight-canary`, `GET /health`, `GET /metrics`.

---

## Security & Scope Matrix (Explicit Boundaries)

| Guaranteed in Code | Requires Operator Setup | Explicitly Out of Scope |
|---|---|---|
| Fail-Closed defaults across missing inputs, undated/stale/future-skewed (`>60s`) snapshots, negative/inverted/undirected open stops, and corrupted state/config | Real broker snapshot via `--context-file` (see [`examples/hyperliquid_readonly_adapter.py`](./examples/hyperliquid_readonly_adapter.py) for a zero-key on-chain reconciler) or explicit `--standalone-rules-only` | **Not** an exchange OMS, order router, or replacement for exchange-native reduce-only stops |
| Serialized `evaluate + reserve` lock (16-thread & 4-process TOCTOU-tested), anti-spoofing defaults (`allow_request_mode_override=False`, `trust_request_positions/equity=False`, non-weakening `step_size`) | Strong `ATLAS_API_TOKEN` + TLS termination (Caddy/Nginx/Tailscale) if ever accessed off loopback (`atlas-gate-server` speaks plain HTTP) | **Not** multi-host HA, RBAC, or four-eyes approval workflow |
| Timed cross-process locked `O_APPEND + fsync` JSONL audit log with `config_sha256`, genesis head check (`first_seq == 1`), and optional `ATLAS_AUDIT_HMAC_KEY` | Out-of-band `ATLAS_AUDIT_HMAC_KEY` **plus** off-host log shipping / external anchoring of `(last_seq, head_sha256)` to detect tail truncation (deleting the last N lines) | **Not** a trading strategy, correlation estimator, or profitability guarantee |

---

## Testing & Benchmarks

```bash
# Zero-dependency stdlib suite (unit, 16-thread/4-process TOCTOU, HTTP fuzzing, 250-trial properties)
python -m unittest discover -s tests -v

# Optional dev extras (Hypothesis property tests + >=85% coverage gate)
pip install -e ".[dev]"
coverage run --source=atlas_risk_guard -m pytest -v && coverage report --fail-under=85

# Reproducible host latency benchmark
python examples/benchmark_gate.py
```

Reference measurements on local Windows (Python 3.12, NVMe, `fsync` enabled; varies by disk/OS):

| Path | P50 | P95 / P99 | Throughput |
|---|---:|---:|---:|
| In-process pure rule evaluation | `0.40 ms` | — | — |
| In-process full `evaluate + reserve + fsync` | `1.77 ms` | `2.26 ms` / `3.18 ms` | `546 ops/s` |
| Loopback HTTP sequential (`atlas-gate-server`) | `4.90 ms` | `6.67 ms` / `16.07 ms` | `162 ops/s` |
| Loopback HTTP 4-thread concurrent | `20.66 ms` | `23.43 ms` / `29.98 ms` | `191 ops/s` |

## License
MIT ([`LICENSE`](./LICENSE)).
