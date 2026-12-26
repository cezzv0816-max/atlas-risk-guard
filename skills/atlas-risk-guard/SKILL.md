---
name: atlas-risk-guard
description: Wrap Python trading bots, autonomous AI/LLM trading agents (LangGraph, OpenAI Agents SDK, TradingAgents, CrewAI, Freqtrade, CCXT, Alpaca, Hyperliquid, Binance, Bybit, IBKR, MT5), Prop Firm (FTMO/Topstep/Apex) desks, or MCP execution tools with Atlas Risk Guard — a zero-dependency, fail-closed deterministic pre-trade risk firewall and least-privilege MCP server. Use whenever adding pre-trade risk checks, stop-loss/leverage/drawdown circuit breakers, anti-fat-finger guards, TOCTOU reservation locks, or MCP safety gates to an automated trading workflow.
---

# Atlas Risk Guard — Agent Integration Skill

Wrap any untrusted strategy or AI trading agent with a deterministic, **fail-closed** pre-trade risk firewall (`atlas-risk-guard`, Python 3.10+ stdlib only, `dependencies = []`, MIT).

> Core principle: **Never use a probabilistic model as the brake for a probabilistic model.** Treat the strategy or LLM caller as untrusted; enforce all risk checks deterministically outside the model with authoritative broker state.

---

## Step 1 — Inspect the Target Trading Codebase

Before editing any code, identify:
1. **Order submission choke points**: Where orders are sent to the exchange/broker (`place_order`, `create_order`, CCXT/Alpaca/Hyperliquid/IBKR/MT5 client calls, Freqtrade `confirm_trade_entry`, or LLM tool functions).
2. **Account base currency & venues**: Confirm authoritative `base_ccy` (e.g., `USDT` for Binance USD-M, `USDC` for Hyperliquid, `USD` for Alpaca/IBKR/Prop Firms, `CNY` for domestic futures) and explicit `(venue, symbol, asset_class)` naming.
3. **Broker state source**: Check how equity, open positions, exchange-side protective stop orders, and live reference prices (`mark_price`) are fetched. Never let the strategy/LLM fabricate its own reference prices, equity, or positions.

---

## Step 2 — Install & Verify Locally (Zero API Keys)

```bash
pip install atlas-risk-guard
atlas-redteam-demo
```

Confirm `atlas-redteam-demo` prints `Audit Chain: VERIFIED` and `VERDICT: PASS | Baseline Allowed: YES | Red-Team Attacks Blocked: 6/6` in under 1 second before integrating.

---

## Step 3 — Pick the Integration Pattern

### Pattern A — In-Process Python (`PreTradeRiskGate` / `guard_tool_call`, ~1.8 ms P50)

Best for Python bots, Freqtrade, LangGraph, OpenAI Agents SDK, CrewAI, and TradingAgents.

```python
from atlas_risk_guard import GateConfig, PreTradeRiskGate, guard_tool_call

gate = PreTradeRiskGate(
    data_dir="data/atlas_risk",
    config=GateConfig.standalone_rules_only(
        mode="shadow",                 # ALWAYS onboard in shadow mode first
        base_ccy="USD",                # Match authoritative broker currency
        max_loss_per_trade_pct=1.0,
        max_daily_loss_pct=3.0,
        max_drawdown_pct=6.0,
    ),
    context_provider=broker_snapshot_callable,  # returns (status_dict, {})
)

# Drop-in wrapper for any LLM/agent broker tool (auto-releases reservation if broker raises):
safe_submit_order = guard_tool_call(
    gate,
    broker_submit_order,
    account_id="main",
    strategy_id="ai-agent",
)
```

For manual order pipelines, follow the **snapshot-gated reservation lifecycle**:
1. Call `verdict = gate.evaluate(order_payload)`.
2. Only submit to the broker if `verdict["allow"] is True`.
3. On broker fill/acceptance, call `gate.confirm_reservation(resv_id, account_id=...)` (holds `FILLED_PENDING_SNAPSHOT` until `status.captured_at >= confirmed_at`).
4. On broker rejection/cancel, call `gate.release_reservation(resv_id, account_id=...)`.
5. For closing/de-risking exits, pass `"reduce_only": True` with exact `quantity` or `notional` so exits bypass entry-only caps and circuit breakers while preventing repeated over-close flips.

### Pattern B — Transparent MCP Firewall Proxy (`atlas-mcp-proxy`) or Least-Privilege `atlas-mcp-server`

**Preferred when the agent already calls a downstream broker MCP server** (e.g., `alpaca-mcp-server`, Hyperliquid MCP, Binance/CCXT MCP): wrap it in-band with `atlas-mcp-proxy` so a prompt-injected LLM cannot skip the check (`integrations/alpaca_mcp_proxy_recipe.md`):

```json
{
  "mcpServers": {
    "alpaca-guarded": {
      "command": "atlas-mcp-proxy",
      "args": [
        "--standalone-rules-only", "--mode", "shadow",
        "--data-dir", "./data/atlas_risk",
        "--context-file", "./data/broker_context.json",
        "--locked-account-id", "ai-desk",
        "--default-venue", "ALPACA", "--base-ccy", "USD",
        "--guard-tools", "place_stock_order,place_crypto_order",
        "--", "alpaca-mcp-server"
      ]
    }
  }
}
```

Or run the standalone least-privilege MCP stdio server (`atlas-mcp-server`):

```json
{
  "mcpServers": {
    "atlas-risk-guard": {
      "command": "atlas-mcp-server",
      "args": [
        "--standalone-rules-only",
        "--data-dir", "./data/atlas_risk",
        "--context-file", "./data/broker_context.json",
        "--locked-account-id", "ai-desk"
      ]
    }
  }
}
```

- Exposes **only** `check_pre_trade_order`, `get_gate_status`, and `run_preflight_canary`.
- Operator mutations (`reset_account`, `record_trade_outcome`, `release_reservation`, `set_entry_pause`) are **intentionally absent** so the LLM cannot self-unlock circuit breakers.

### Pattern C — Authenticated Loopback HTTP Gateway (`atlas-gate-server`)

Use for multi-process or multi-language desks on the same host:

```bash
ATLAS_API_TOKEN="<strong-trader-token>" \
ATLAS_OPERATOR_TOKEN="<distinct-strong-operator-token>" \
  atlas-gate-server --standalone-rules-only --context-file data/broker_context.json
```

- Give strategies ONLY `ATLAS_API_TOKEN` (`POST /api/v1/pre-trade-check` + read-only `GET`).
- Restrict `ATLAS_OPERATOR_TOKEN` (`confirm`, `release`, `outcome`, `reset`) to the trusted OMS reconciler or local operator.

---

## Step 4 — Wire an Honest Read-Only Broker Snapshot

Use or mirror one of the bundled read-only adapters (zero trading/withdrawal permissions, atomic `os.replace`, `>= 99.9%` protective stop coverage, honest `"news": None`):

- Binance USD-M (`base_ccy="USDT"`): `adapters/binance_usdm_readonly.py`
- Bybit V5 Unified (`base_ccy="USDT"` or `"USD"`): `adapters/bybit_v5_readonly.py`
- Hyperliquid On-Chain Perps (`base_ccy="USDC"`, zero keys): `examples/hyperliquid_readonly_adapter.py`
- Interactive Brokers (`readonly=True`): `adapters/ibkr_readonly.py`
- MetaTrader 5 / Prop Firms: `adapters/mt5_readonly.py`

For Prop Firm challenges (FTMO / Topstep / Apex), use the pre-calibrated preset helper in `integrations/prop_firm_ftmo_guard.py` (`build_prop_firm_config("ftmo_100k" | "topstep_50k" | "apex_50k")`).
For multi-agent Claude Code / LLM trading desks (where an LLM prompt acts as "Risk Manager"), wire Atlas as a deterministic non-LLM **Agent #8** right before the broker API — see `examples/claude_code_desk_agent8.py`.

---

## Step 5 — Mandatory Shadow Onboarding & Audit Checks

1. Start in `mode="shadow"` (logs full verdicts & reasons without blocking orders yet; system/corruption errors still fail closed).
2. Run pre-session health probe and audit chain verification:
   ```bash
   atlas-preflight-canary --standalone-rules-only --data-dir data/atlas_risk
   atlas-verify-audit data/atlas_risk/pre_trade_audit.jsonl
   atlas-audit-report data/atlas_risk/pre_trade_audit.jsonl --format md
   ```
3. Only switch to `mode="enforce"` after the user reviews shadow verdicts and confirms zero false blocks from misconfigured currency or snapshot paths.

---

## Non-Negotiable Security Invariants

Read `references/security-invariants.md` before changing any `GateConfig` default. Never:
- Set `allow_request_mode_override=True`, `trust_request_positions=True`, `trust_request_equity=True`, `trust_request_reference_price=True`, or `trust_request_fx_and_multiplier=True` in production.
- Set `ATLAS_API_TOKEN == ATLAS_OPERATOR_TOKEN` or hand operator tokens to LLM prompts/tools.
- Fabricate `news.checked_at = now()` when no real macro/news feed exists (use `GateConfig.standalone_rules_only(...)` / `--standalone-rules-only` instead).
- Treat `atlas-risk-guard` as a replacement for exchange-native reduce-only stop orders or full OMS reconciliation.
