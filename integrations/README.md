# Ecosystem Integrations (Zero Runtime Dependencies)

Drop-in bridges connecting **`atlas-risk-guard`** to major AI trading agent frameworks, MCP clients, and Prop Firm / MT5 desks — keeping the core kernel **~450 KB pure Python stdlib** with zero third-party bloat.

| Ecosystem | Integration | What It Protects Against | Self-Test |
|---|---|---|---|
| **Transparent MCP Firewall Proxy (Alpaca / Hyperliquid / Binance / CCXT MCPs)** | [`atlas-mcp-proxy`](../atlas_risk_guard/mcp_proxy.py) · [Alpaca Recipe](./alpaca_mcp_proxy_recipe.md) | Sits in-band over stdio JSON-RPC 2.0 in front of ANY broker MCP with zero downstream edits: passes read-only tools, strips withdrawal/operator tools from `tools/list`, enforces 14 Fail-Closed rules + auto-confirm/rollback on order tools, blocks JSON-RPC batch smuggling | `atlas-mcp-proxy --self-test` |
| **Claude Code Native Plugin (`PreToolUse` Hard Wall)** | [`.claude-plugin/`](../.claude-plugin/plugin.json) · [`atlas-claude-hook`](../atlas_risk_guard/claude_hook.py) | Installable via `claude plugin marketplace add cezzv0816-max/atlas-risk-guard`; passes normal coding tools in `<5ms`, hard-denies (`exit 2`) hostile orders, withdrawals, or missing broker context | `atlas-claude-hook --self-test` |
| **MCP (Claude Desktop, Cursor, Windsurf, OpenAI Agents SDK, LangGraph)** | [`atlas-mcp-server`](../atlas_risk_guard/mcp_server.py) | Least-privilege MCP stdio server exposing `check_pre_trade_order`, `get_gate_status`, `run_preflight_canary` (**intentionally blocks** operator mutations like circuit-breaker reset or reservation release over MCP) | `atlas-mcp-server --self-test` |
| **Claude Code / Multi-Agent Crypto Desks ("Agent #8" Hard Brake)** | [`examples/claude_code_desk_agent8.py`](../examples/claude_code_desk_agent8.py) | Replaces LLM-prompt "Risk Manager" layers with a deterministic non-LLM brake: blocks 20x + slippage blowup orders, forged `mark_price` hallucinations, and duplicate `reduce_only` over-close flips | `python examples/claude_code_desk_agent8.py --self-test` |
| **TradingAgents / Kronos / Multi-Agent LLM Desks** | [`integrations/tradingagents_guard.py`](./tradingagents_guard.py) | Normalizes raw multi-agent `BUY`/`SELL`/`HOLD` JSON/text outputs, fails closed on malformed prose, blocks hallucinated prices & currency spoofing, auto-rolls back reservations on broker errors | `python integrations/tradingagents_guard.py --self-test` |
| **LangGraph / OpenAI Agents SDK / CrewAI Tools** | [`integrations/langgraph_openai_tool_guard.py`](./langgraph_openai_tool_guard.py) | 10-line `guard_tool_call(...)` wrapper around any `@tool` / `@function_tool` broker executor; returns structured JSON denials to the LLM without touching the broker | `python integrations/langgraph_openai_tool_guard.py --self-test` |
| **Prop Firms (FTMO / Topstep / Apex + MT5)** | [`integrations/prop_firm_ftmo_guard.py`](./prop_firm_ftmo_guard.py) | Pre-calibrated hard daily-loss & latched trailing-drawdown buffers *inside* challenge breach rules, configurable CET/CME/EST session rollover, and safe `reduce_only` exits that cannot flip long into naked short | `python integrations/prop_firm_ftmo_guard.py --self-test` |

---

## Quick MCP Client Config (Claude Desktop / Cursor / Windsurf)

```json
{
  "mcpServers": {
    "atlas-risk-guard": {
      "command": "atlas-mcp-server",
      "args": [
        "--standalone-rules-only",
        "--context-file", "/abs/path/to/broker_context.json",
        "--data-dir", "/abs/path/to/atlas-data",
        "--locked-account-id", "ai-desk-main"
      ]
    }
  }
}
```

> **Threat-model boundary**: An untrusted LLM connecting via MCP can **evaluate orders** and **inspect status/canary**, but **cannot** call `reset_account`, `record_trade_outcome`, `release_reservation`, `confirm_reservation`, or toggle `entry_pause`. Keep those strictly on the human/OMS operator plane (`atlas-account-reset`, `atlas-entry-pause`, or `ATLAS_OPERATOR_TOKEN`).
