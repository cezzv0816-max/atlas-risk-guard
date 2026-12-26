# Safety Recipe: Wrapping `alpaca-mcp-server` (or Any Broker MCP) With `atlas-mcp-proxy`

> **Why wrap instead of trusting a prompt?**
> Calling a standalone risk MCP tool relies on the LLM remembering to ask permission first. Under indirect prompt injection (e.g., malicious instructions hidden in scraped financial news) or multi-turn context drift, an agent can skip the check and call `place_stock_order` directly.
>
> **`atlas-mcp-proxy`** sits directly in the stdio JSON-RPC 2.0 pipe in front of `alpaca-mcp-server` (or Binance / Bybit / Hyperliquid / CCXT / IBKR MCP servers) with **zero code changes** to the downstream broker MCP and **zero third-party dependencies**.

---

## Architecture

```text
Claude Desktop / Claude Code / Cursor / OpenClaw
                    │  JSON-RPC 2.0 (stdio)
                    ▼
       ┌─────────────────────────┐
       │    atlas-mcp-proxy      │ ◄── Authoritative read-only broker snapshot
       │  (Python stdlib, 0 dep) │     (`--context-file broker_context.json`)
       │                         │
       │ • Read-only tools  ──►  │ Pass straight through (`get_account`, `get_positions`, ...)
       │ • Withdrawal tools ──►  │ Stripped from `tools/list` + hard-blocked
       │ • Order tools      ──►  │ 14 Fail-Closed rules + atomic reservation + SHA-256 audit
       │    ├─ DENY         ──►  │ Dropped physically; structured `isError` returned to LLM
       │    └─ ALLOW        ──►  │ Forwarded downstream; auto-confirm on OK / rollback on error
       └─────────────────────────┘
                    │  Only verified, risk-budgeted orders pass
                    ▼
           alpaca-mcp-server
```

---

## 1. Install & Verify Locally (Zero API Keys)

```bash
pip install atlas-risk-guard
atlas-mcp-proxy --self-test
python adapters/alpaca_readonly.py --self-test
```

Run the bundled zero-dependency read-only Alpaca reconciler (Paper API by default, read-only GET endpoints only) to keep `broker_context.json` fresh with verified stop-loss coverage:

```bash
APCA_API_KEY_ID=... APCA_API_SECRET_KEY=... \
  python adapters/alpaca_readonly.py --out /abs/path/to/broker_context.json --interval 15
```

Expected output confirms:
- `withdraw_funds` is stripped from `tools/list` and hard-blocked before downstream;
- a hallucinated price + forged `mark_price` order is blocked (`PRICE_DEVIATION_EXCEEDS_LIMIT`) and never reaches the broker;
- a downstream broker error automatically rolls back the in-flight reservation;
- a legitimate order passes through and settles into `FILLED_PENDING_SNAPSHOT`;
- the append-only SHA-256 audit chain passes verification.

---

## 2. Drop-In MCP Client Configuration (Claude Desktop / Cursor / Windsurf)

Start in non-blocking **`shadow`** mode first, inspect `atlas-audit-report`, then flip `--mode` to `enforce`:

```json
{
  "mcpServers": {
    "alpaca-guarded": {
      "command": "atlas-mcp-proxy",
      "args": [
        "--standalone-rules-only",
        "--mode", "shadow",
        "--data-dir", "/abs/path/to/atlas-data",
        "--context-file", "/abs/path/to/broker_context.json",
        "--locked-account-id", "alpaca-paper-01",
        "--default-venue", "ALPACA",
        "--default-asset-class", "equity",
        "--base-ccy", "USD",
        "--guard-tools", "place_stock_order,place_crypto_order,place_option_order",
        "--",
        "alpaca-mcp-server"
      ]
    }
  }
}
```

### Wrapping Other Broker MCP Servers
- **Hyperliquid / Crypto Perp MCPs**: set `--default-venue HYPERLIQUID --default-asset-class crypto --base-ccy USDC` and `--guard-tools` to your venue's order placement tools (or keep the default execution regex).
- **Custom argument names**: pass `--arg-map '{"notional":"usd_size","stop_price":"sl_px"}'` if a downstream MCP uses non-standard field names.
- **Keep operator actions off MCP**: never pass `ATLAS_OPERATOR_TOKEN` into the LLM environment; run `atlas-entry-pause`, `atlas-account-reset`, and `atlas-audit-report` strictly from your local operator shell.
