# Atlas Risk Guard (`v2.5.0`)

<p align="left">
  <a href="https://github.com/cezzv0816-max/atlas-risk-guard/actions/workflows/ci.yml"><img src="https://github.com/cezzv0816-max/atlas-risk-guard/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <a href="https://github.com/cezzv0816-max/atlas-risk-guard/actions/workflows/codeql.yml"><img src="https://github.com/cezzv0816-max/atlas-risk-guard/actions/workflows/codeql.yml/badge.svg" alt="CodeQL SAST" /></a>
  <a href="https://pypi.org/project/atlas-risk-guard/"><img src="https://img.shields.io/pypi/v/atlas-risk-guard?style=flat-square&amp;color=2ea043&amp;label=PyPI" alt="PyPI Version" /></a>
  <img src="https://img.shields.io/badge/Python-3.10%2B%20Zero%20Deps-3776ab?style=flat-square" alt="Python 3.10+ Zero Dependencies" />
  <img src="https://img.shields.io/badge/Coverage-89%25%20%28gate%20%E2%89%A585%25%29-2ea043?style=flat-square" alt="Coverage 89%" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-0969da?style=flat-square" alt="MIT License" /></a>
  <a href="https://glama.ai/mcp/servers/cezzv0816-max/atlas-risk-guard"><img src="https://glama.ai/mcp/servers/cezzv0816-max/atlas-risk-guard/badges/score.svg" alt="Glama MCP Score A" height="20" /></a>
  <a href="https://deepwiki.com/cezzv0816-max/atlas-risk-guard"><img src="https://img.shields.io/badge/DeepWiki-Architecture-4c9aff?style=flat-square" alt="DeepWiki" /></a>
</p>

**Embeddable Fail-Closed Pre-Trade Risk Kernel for Untrusted Strategies & AI Trading Agents** — *Never use a probabilistic model as the brake for a probabilistic model.* (Python 3.10+ stdlib only, `dependencies = []`, MIT).

[简体中文](./README_ZH.md) · [Architecture](./ARCHITECTURE.md) · [Agent Skill (`SKILL.md`)](./skills/atlas-risk-guard/SKILL.md) · [MCP & Ecosystem Integrations](./integrations/README.md) · [Read-Only Adapters](./adapters/README.md) · [Security & Threat Model](./SECURITY.md) · [AI Spec (`llms.txt`)](./llms.txt) · [Changelog](./CHANGELOG.md) · [Visual Cockpit UI](https://github.com/cezzv0816-max/atlas-risk-cockpit)

> **What it is**: A zero-dependency, deterministic **pre-trade circuit breaker & bidirectional snapshot-gated reservation engine** that runs in-process or over two-role authenticated loopback HTTP. Designed under the threat model that **strategy / LLM agent code is untrusted**: hallucinated prices, forged `ccy`/`quote_ccy`/`fx_rate`/`contract_multiplier`, runaway order loops, concurrent/repeated exits, stale snapshots, and corrupted state all fail closed — leaving a hash-chained audit trail. Built for **AI/LLM trading agents**, **Prop Firm evaluations (FTMO/Topstep/Apex)**, and **multi-strategy Python desks** (Freqtrade/CCXT/Hyperliquid/IBKR/MT5/VnPy). **Not** a trading strategy, **not** an OMS replacement, and **not** a profitability tool.

<p align="center">
  <img src="./docs/redteam-demo.png" alt="Atlas Risk Guard v2.4.0 Live Red-Team CLI Demo — 6/6 Real LLM & Bot Exploits Blocked in 93ms" width="92%" />
</p>

---

## Try in 10 Seconds (Zero API Keys, Zero Dependencies)

```bash
# 1. Watch 6 real LLM/bot exploits fail closed live against the kernel (<1s, 0 keys):
pip install atlas-risk-guard && atlas-redteam-demo

# 2. Wrap ANY broker MCP server (Alpaca / Hyperliquid / Binance / CCXT) transparently:
atlas-mcp-proxy --self-test

# 3. Install as a native Claude Code Plugin (PreToolUse hard wall + Skill + MCP):
claude plugin marketplace add cezzv0816-max/atlas-risk-guard
claude plugin install atlas-risk-guard@atlas-risk-guard

# 4. Or install as a portable Agent Skill (Claude Code / Cursor / Codex / Antigravity):
npx skills add cezzv0816-max/atlas-risk-guard
```

> **Unbypassable Middleware (`v2.5.0`)**: Unlike prompt rules or optional sidecar tools that a prompt-injected LLM can forget to call, **`atlas-mcp-proxy`** intercepts execution tools *inside the JSON-RPC stdio pipe* before reaching `alpaca-mcp-server` or any broker MCP, and **`atlas-claude-hook`** enforces a deterministic Claude Code `PreToolUse` hard wall (`exit 2`). See [`integrations/alpaca_mcp_proxy_recipe.md`](./integrations/alpaca_mcp_proxy_recipe.md).

---

## 25-Line Quickstart (In-Process, Zero Socket Overhead)

```python
from datetime import datetime, timezone
from atlas_risk_guard import GateConfig, PreTradeRiskGate

def broker_snapshot():
    now = datetime.now(timezone.utc).isoformat()
    return (
        {
            "captured_at": now,
            "reference_prices": {"BINANCE:BTC": 94150.0},
            "operator_summary": {"account_balance": {"equity": 1000.0}, "position_exposure": {"rows": []}},
        },
        {},
    )

gate = PreTradeRiskGate(
    data_dir="data",
    config=GateConfig.standalone_rules_only(mode="enforce", max_loss_per_trade_pct=1.0),
    context_provider=broker_snapshot,
)

verdict = gate.evaluate({
    "account_id": "main", "strategy_id": "trend-4h", "client_order_id": "ord-001",
    "venue": "BINANCE", "symbol": "BTC/USDT", "asset_class": "crypto", "side": "LONG",
    "entry_price": 94200.0, "stop_price": 91400.0, "notional": 200.0, "ccy": "USD",
    "min_notional": 100.0, "step_size": 0.001,
})
if verdict["allow"]:
    resv_id = verdict["reservation"]["reservation_id"]
    # ... submit order to broker ...
    gate.confirm_reservation(resv_id, account_id="main")  # holds FILLED_PENDING_SNAPSHOT until broker snapshot catches up
```

Run standalone examples & read-only broker reconcilers (zero external packages):
```bash
python examples/quickstart_inproc.py
python examples/ai_agent_guard.py
python examples/claude_code_desk_agent8.py --self-test  # Drop-in non-LLM Agent #8 hard brake for Claude Code / LLM desks
python examples/multi_market_futures_fx.py
python adapters/binance_usdm_readonly.py --self-test
python adapters/bybit_v5_readonly.py --self-test
python adapters/ibkr_readonly.py --self-test
python adapters/mt5_readonly.py --self-test
python examples/hyperliquid_readonly_adapter.py --self-test
```

### Honest Read-Only Broker Reconcilers ([`adapters/`](./adapters/README.md))
Every adapter requires **zero trading/withdrawal permissions**, verifies **>= 99.9% protective stop-order size coverage**, uses real exchange timestamps, and honestly emits `"news": null` (never fabricates news freshness):

| Venue / Market | Adapter | Deps | Offline Self-Test |
|---|---|---|---|
| **Binance USD-M Futures** | [`adapters/binance_usdm_readonly.py`](./adapters/binance_usdm_readonly.py) | Zero (stdlib) | `--self-test` |
| **Bybit V5 Unified Account** | [`adapters/bybit_v5_readonly.py`](./adapters/bybit_v5_readonly.py) | Zero (stdlib) | `--self-test` |
| **Hyperliquid On-Chain Perps** | [`examples/hyperliquid_readonly_adapter.py`](./examples/hyperliquid_readonly_adapter.py) | Zero (stdlib, zero keys) | `--self-test` |
| **Interactive Brokers (IBKR)** | [`adapters/ibkr_readonly.py`](./adapters/ibkr_readonly.py) | Pure: zero / live: `ib_async` (`readonly=True`) | `--self-test` |
| **MetaTrader 5 (Forex / Prop Firm)** | [`adapters/mt5_readonly.py`](./adapters/mt5_readonly.py) | Pure: zero / live: `MetaTrader5` | `--self-test` |

---

## Key Capabilities (`v2.5.0`)

### 1. Snapshot-Gated Reservations (`ENTRY` & `REDUCE_ONLY`) + Non-Expiring Confirmed Fills
- `context_provider()` runs **outside** the serialized state lock so slow broker I/O never blocks unrelated orders; rule evaluation + durable reservation persistence (`fsync_state=True`) execute atomically under a thread lock + timed cross-process OS file lock (Windows `msvcrt` & POSIX `fcntl`).
- `confirm_reservation()` marks a fill as `FILLED_PENDING_SNAPSHOT` (`confirmed_at = now`). By default (`expire_confirmed_reservations_on_ttl=False`), confirmed fills **never silently vanish on TTL timeout** — they settle ONLY when an authoritative broker snapshot catches up (`status.captured_at >= confirmed_at`) or an operator explicitly calls `release_reservation()`, flagging `snapshot_overdue=True` and `atlas_gate_overdue_confirmed_reservations` in `/metrics` if the broker snapshot lags past TTL.
- `client_order_id` idempotency verifies a canonical SHA-256 **`request_fingerprint`** across ALL risk-relevant fields (`stop_price`, `entry_price`, `strategy_id`, `notional`, `ccy`, `quote_ccy`, `fx_rate`, `contract_multiplier`, `config_sha256`, etc.) and re-checks `EntryPause` + `AccountCircuitBreakers` on entry replays.
- **Hardened `reduce_only=True` exits**: verified against live opposite-side open positions **minus active/confirmed in-flight `kind="REDUCE_ONLY"` exit reservations** (blocking repeated/concurrent over-close flips across both quantity and notional), enforcing mandatory size verification (`REDUCE_ONLY_SIZE_UNVERIFIABLE_FAIL_CLOSED`), limit-exit `PriceDeviationRule`, and a dedicated exit rate limit (`max_reduce_orders_per_minute`) — while bypassing entry-only caps, `entry_pause`, and circuit breakers.

### 2. Pluggable 14-Rule Pipeline (`Rule` Protocol)
Every rule is an independent, unit-testable class in [`atlas_risk_guard/rules.py`](./atlas_risk_guard/rules.py). Register custom rules via `PreTradeRiskGate(extra_rules=[...])` or `gate.register_rule(...)`:

| # | Rule | Enforced Check | Primary Reason Codes |
|---:|---|---|---|
| 1 | `InputSchemaRule` | Explicit `(venue, symbol, asset_class)`, locked `ccy`/`quote_ccy`/`fx_rates`/`instrument_specs` anti-spoofing, multiplier/notional cross-check | `INVALID_SYMBOL_OR_SIDE`, `ACCOUNT_CCY_MISMATCH_FAIL_CLOSED`, `INSTRUMENT_QUOTE_CCY_UNSPECIFIED_FAIL_CLOSED`, `FX_RATE_*`, `CONTRACT_MULTIPLIER_*` |
| 2 | `StopLossRule` | Mandatory positive structural stop-loss & direction sanity | `STOP_PRICE_MISSING`, `STOP_DIRECTION_INVALID` |
| 3 | `StopWidthCeilingRule` | Per-symbol / per-asset-class stop distance ceiling (`params_by` overridable) | `FINAL_STOP_DISTANCE_INVALID` |
| 4 | `PriceDeviationRule` | Default-on (`require_reference_price=True`, `trust_request_reference_price=False`) anti-fat-finger check vs `status.reference_prices` | `PRICE_DEVIATION_EXCEEDS_LIMIT`, `REFERENCE_PRICE_MISSING_FAIL_CLOSED`, `REFERENCE_PRICE_UNTRUSTED_FAIL_CLOSED` |
| 5 | `MaxOrderNotionalRule` | Absolute (`max_single_order_notional`) & equity-ratio single-order notional caps | `SINGLE_ORDER_NOTIONAL_EXCEEDS_CAP`, `SINGLE_ORDER_EQUITY_RATIO_EXCEEDS_CAP` |
| 6 | `OrderRateLimitRule` | Per-`(account_id, strategy_id)` sliding 60s order rate limit (stops runaway AI loops) | `ORDER_RATE_LIMIT_EXCEEDED` |
| 7 | `AccountCircuitBreakerRule` | Gateway-computed daily loss vs `day_start_equity` (configurable trading-day timezone/rollover), latched HWM drawdown halt (audited `atlas-account-reset`), auto-recovering consecutive-loss cooldown | `DAILY_LOSS_LIMIT_EXCEEDED`, `MAX_DRAWDOWN_HALT_ACTIVE`, `CONSECUTIVE_LOSS_COOLDOWN_ACTIVE` |
| 8 | `SingleTradeRiskBudgetRule` | Post-rounding (`step_size` / `min_notional`, non-weakening) + authoritative `contract_multiplier` + `fx_rate` + fee/slippage/gap buffer loss % | `TRADE_RISK_EXCEEDS_LIMIT`, `RISK_INPUT_MISSING_FAIL_CLOSED` |
| 9 | `AccountFreshnessAndCoverageRule` | Independent `status` timestamp freshness + positive/directional exchange stops on all open positions | `ACCOUNT_CONTEXT_STALE_FAIL_CLOSED`, `ACCOUNT_CONTEXT_TIMESTAMP_MISSING_FAIL_CLOSED`, `EXISTING_POSITION_UNPROTECTED` |
| 10 | `PortfolioExposureRule` | Total slots, configurable `sector_map` + `other` cap, and gross leverage across `open_positions + inflight_reservations` | `POSITION_SLOT_FULL`, `SECTOR_CORRELATION_CAP`, `LEVERAGE_EXCEEDS_LIMIT` |
| 11 | `MacroCalendarRule` | Word-boundary regex (`\bFOMC\|FED\|CPI\b`, never matches `FEDEX`) + independent `news` freshness | `FOMC_MACRO_BLACKOUT_ACTIVE`, `MACRO_CONTEXT_*_FAIL_CLOSED` |
| 12 | `EarningsGuardRule` | ±24h instrument-matched earnings blackout + independent `news` freshness | `EARNINGS_WINDOW_24H_PROTECTION`, `EARNINGS_CONTEXT_*_FAIL_CLOSED` |
| 13 | `NewsCatalystVetoRule` | 24h-freshness counter-news VETO with independent `status`/`news` freshness | `CATALYST_VETO_ACTIVE`, `NEWS_CONTEXT_*_FAIL_CLOSED` |
| 14 | `EntryPauseRule` | Atomic file-backed operational entry pause (`atlas-entry-pause on/off`); verified `reduce_only` exits stay unaffected | `ENTRY_PAUSE_ACTIVE`, `ENTRY_PAUSE_FILE_INVALID` |

### 3. Two-Role Authenticated Production Server (`atlas-gate-server`)
```bash
# Separate Trader token (pre-trade-check + GET) vs Operator/OMS token (confirm/release/outcome/reset):
ATLAS_API_TOKEN="<trader-secret>" ATLAS_OPERATOR_TOKEN="<distinct-operator-secret>" \
  atlas-gate-server --context-file data/broker_context.json

# Or standalone rules-only mode (11/14 core rules active; only external macro/earnings/news are DISABLED_BY_CONFIG):
ATLAS_API_TOKEN="<trader-secret>" ATLAS_OPERATOR_TOKEN="<distinct-operator-secret>" \
  atlas-gate-server --standalone-rules-only
```
- **Trader token (`ATLAS_API_TOKEN`)**: `POST /api/v1/pre-trade-check`, `GET /api/v1/reservations`, `GET /api/v1/pre-trade-check/{history,verify,report}`, `GET /api/v1/entry-pause`, `GET/POST /api/v1/preflight-canary`, `GET /health`, `GET /metrics`.
- **Operator token (`ATLAS_OPERATOR_TOKEN`)** *(must differ from `ATLAS_API_TOKEN`; returns 403 if unset)*: `POST /api/v1/reservations/{id}/{confirm,release}`, `POST /api/v1/account-state/{outcome,reset}`, opt-in `POST /api/v1/entry-pause`.
- **Audited local CLIs**: `atlas-redteam-demo`, `atlas-mcp-server`, `atlas-entry-pause`, `atlas-account-reset`, `atlas-verify-audit`, `atlas-audit-report`, `atlas-preflight-canary`.

### 4. Least-Privilege MCP Server & AI Agent Ecosystem Bridges ([`integrations/`](./integrations/README.md))
```bash
# Run zero-dep MCP stdio server for Claude Desktop / Cursor / OpenAI Agents SDK / LangGraph:
atlas-mcp-server --standalone-rules-only --context-file data/broker_context.json --locked-account-id ai-desk
```
- Exposes **only** `check_pre_trade_order`, `get_gate_status`, and `run_preflight_canary` over MCP JSON-RPC 2.0 (`2024-11-05`). Operator mutations (`reset_account`, `record_trade_outcome`, `release_reservation`, `set_entry_pause`) are **intentionally excluded** so an untrusted LLM cannot self-unlock circuit breakers.
- Ready-to-run zero-dep bridges in [`integrations/`](./integrations/README.md): **`TradingAgents` / `Kronos`** (`tradingagents_guard.py`), **LangGraph / OpenAI Agents SDK `guard_tool_call`** (`langgraph_openai_tool_guard.py`), and **FTMO / Topstep / Apex Prop Firm presets** (`prop_firm_ftmo_guard.py`).

---

## Security & Scope Matrix (Explicit Boundaries)

| Guaranteed in Code | Requires Operator Setup | Explicitly Out of Scope |
|---|---|---|
| Fail-Closed defaults across missing inputs, undated/stale/future-skewed (`>60s`) snapshots, negative/inverted/undirected open stops, caller-forged `ccy`/`quote_ccy`/`mark_price`/`fx_rate`/`contract_multiplier`, and corrupted state/config | Real broker snapshot via `--context-file` using any of the **5 bundled read-only adapters** in [`adapters/`](./adapters/README.md) (Binance USD-M, Bybit V5, Hyperliquid, IBKR, MT5 — all enforce `>=99.9%` stop coverage, align `base_ccy`, and emit `news=None`) + external macro/news feed or `--standalone-rules-only` (keeps **11/14** core rules active; disables only the 3 external calendar/news rules) | **Not** an exchange OMS, order router, or replacement for exchange-native reduce-only stops |
| Lock-free context fetch + serialized `evaluate + reserve` (`fsync_state=True`), snapshot-gated confirm, full-fingerprint idempotency, verified `reduce_only`, and two-role HTTP token split (`ATLAS_API_TOKEN` vs `ATLAS_OPERATOR_TOKEN`) | Distinct strong `ATLAS_API_TOKEN` & `ATLAS_OPERATOR_TOKEN`, plus TLS termination (Caddy/Nginx/Tailscale) if ever accessed off loopback | **Not** multi-host HA, fine-grained RBAC, or four-eyes approval workflow |
| Timed cross-process locked `O_APPEND + fsync` JSONL audit log with `config_sha256`, genesis head check (`first_seq == 1`), audited operator resets, and optional `ATLAS_AUDIT_HMAC_KEY` | Out-of-band `ATLAS_AUDIT_HMAC_KEY` **plus** off-host log shipping / external anchoring of `(last_seq, head_sha256)` to detect tail truncation | **Not** a trading strategy, rolling correlation estimator, or profitability guarantee |

---

## Testing & Benchmarks

```bash
# Zero-dependency stdlib suite (60 tests: unit, CLI, HTTP, MCP protocol, live red-team demo & Agent Skill checks, 16-thread/4-process TOCTOU, 250-trial properties, audit PoCs, 5 adapters & 3 ecosystem bridges)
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
| In-process pure rule evaluation | `0.45 ms` | — | — |
| In-process full `evaluate + reserve + fsync` | `1.83 ms` | `2.17 ms` / `2.32 ms` | `542 ops/s` |
| Loopback HTTP sequential (`atlas-gate-server`) | `5.70 ms` | `6.26 ms` / `16.23 ms` | `159 ops/s` |
| Loopback HTTP 4-thread concurrent | `20.10 ms` | `21.22 ms` / `40.68 ms` | `185 ops/s` |

## License
MIT ([`LICENSE`](./LICENSE)).
