# Changelog

## [2.5.0] - 2026-12-26

Unbypassable Agent Ecosystem Middleware — **Transparent MCP Firewall Proxy (`atlas-mcp-proxy`)** & **Native Claude Code Plugin + `PreToolUse` Hard Wall (`.claude-plugin/` + `atlas-claude-hook`)** (`dependencies = []` preserved):

### Added
- **Transparent Fail-Closed MCP Stdio Firewall Proxy (`atlas_risk_guard/mcp_proxy.py`, CLI `atlas-mcp-proxy`)**: Wraps ANY downstream broker MCP server (`alpacahq/alpaca-mcp-server`, Hyperliquid MCP, Binance/Bybit/CCXT MCP, IBKR/MT5 MCP) in-band over stdio JSON-RPC 2.0 with zero downstream code changes. Read-only tools pass straight through; withdrawal/operator tools are stripped from `tools/list` and hard-blocked; execution tools are intercepted and evaluated through `PreTradeRiskGate` before reaching the broker (auto-confirming into `FILLED_PENDING_SNAPSHOT` on success, auto-rolling back on downstream errors, rejecting JSON-RPC batch smuggling and id-less notifications fail-closed). Includes offline `--self-test` over real OS subprocess pipes.
- **Native Claude Code Plugin & Deterministic `PreToolUse` Hook (`.claude-plugin/marketplace.json`, `.claude-plugin/plugin.json`, `hooks/hooks.json`, `.mcp.json`, `atlas_risk_guard/claude_hook.py`, CLI `atlas-claude-hook`)**: Installable in Claude Code via `claude plugin marketplace add cezzv0816-max/atlas-risk-guard`. Normal coding tools pass in `<5ms` (exit `0`), while broker order-execution and withdrawal tools hit the deterministic `PreToolUse` wall (exit `2` + structured `permissionDecision: "deny"` on risk violations, forged prices, or missing `ATLAS_CONTEXT_FILE`).
- **Ecosystem Safety Recipes**: Added `integrations/alpaca_mcp_proxy_recipe.md` and `examples/claude_code_desk_agent8.py` (drop-in non-LLM Agent #8 hard brake for multi-agent Claude Code crypto desks).
- **Tests (`tests/test_mcp_proxy_and_claude_hook.py`)**: Full protocol, anti-bypass, real-subprocess pipe, hook exit-code, and `.claude-plugin` manifest tests wired into CI.

## [2.4.0] - 2026-12-26

Zero-friction developer onboarding — **SDK + MCP Server + Agent Skill (`SKILL.md`)** trinity and instant zero-API-key red-team CLI demo (`dependencies = []` preserved):

### Added
- **Official Agent Skill Package (`skills/atlas-risk-guard/SKILL.md` + `references/security-invariants.md`)**: Follows the open Agent Skills convention (`npx skills add cezzv0816-max/atlas-risk-guard`) so Claude Code, Cursor, Codex, GitHub Copilot, and Antigravity can automatically wire `PreTradeRiskGate`, `guard_tool_call`, `atlas-mcp-server`, read-only broker adapters, and mandatory `shadow`-first onboarding without weakening any security invariant.
- **Zero-API-Key Live Red-Team CLI (`atlas_risk_guard/redteam_demo.py`, CLI `atlas-redteam-demo`, API `run_redteam_demo`)**: Executes 1 legitimate baseline order plus 6 real adversarial attacks (forged `mark_price`, cross-currency `quote_ccy` 8x leverage shrink, 16-thread TOCTOU stampede, repeated `reduce_only` exit flip, MCP operator privilege escalation, stale snapshot + `step_size` weakening bypass) against the live kernel & `verify_audit_chain()` inside an isolated temp directory in `<1s`. Supports `--json`, `--no-color`, `--pace <sec>` (for GIF/asciinema demos), and `--self-test` (wired into CI).
- **Tests (`tests/test_redteam_demo_and_skill.py`)**: Full coverage of `run_redteam_demo`, CLI flags, color formatting, and Agent Skill frontmatter/reference validation.

## [2.3.0] - 2026-12-26

Zero-dependency MCP (Model Context Protocol) server & major-project ecosystem bridges — keeping `dependencies = []`:

### Added
- **Least-Privilege MCP Stdio Server (`atlas_risk_guard/mcp_server.py`, CLI `atlas-mcp-server`)**: Standard JSON-RPC 2.0 MCP server (`2024-11-05`) for Claude Desktop, Cursor, Windsurf, OpenAI Agents SDK, and LangGraph exposing strictly least-privilege tools (`check_pre_trade_order`, `get_gate_status`, `run_preflight_canary`). Intentionally does NOT expose operator mutations (`reset_account`, `record_trade_outcome`, `release_reservation`, `confirm_reservation`, `set_entry_pause`) so an untrusted LLM cannot self-unlock circuit breakers or lift `entry_pause`. Supports `--locked-account-id`, `--standalone-rules-only`, and `--self-test`.
- **Generic Agent Tool-Call Wrapper (`guard_tool_call`)**: 10-line drop-in wrapper for LangGraph / OpenAI Agents SDK / CrewAI broker tools returning structured JSON denials on `DENY` (never invoking the broker) and automatically rolling back reservations if the broker tool raises.
- **Ecosystem Bridges (`integrations/`)**:
  - `integrations/tradingagents_guard.py` — Fail-closed decision normalizer & broker guard for `TauricResearch/TradingAgents`, `Kronos`, and multi-agent LLM desks.
  - `integrations/prop_firm_ftmo_guard.py` — Pre-calibrated Prop Firm challenge presets (`ftmo_100k`, `topstep_50k`, `apex_50k`) with conservative daily-loss & latched HWM buffers inside firm limits, configurable CET/CME/EST rollover, and safe `reduce_only` exits.
  - `integrations/langgraph_openai_tool_guard.py` — Drop-in tool-call guard example for LangGraph / OpenAI Agents SDK / CrewAI.
- **Tests (`tests/test_mcp_and_integrations.py`)**: Full MCP JSON-RPC protocol, least-privilege adversarial rejection, `guard_tool_call` rollback, and integration self-tests wired into CI.

## [2.2.0] - 2026-12-25

Complete closure of currency-identity anti-spoofing, `reduce_only` exit-reservation accounting, and non-expiring confirmed fill tracking:

### Security Fixes
- **Authoritative Account `ccy` & Instrument `quote_ccy` Lock (`gate.py`)**: Account base currency is now resolved strictly from authoritative `status.account_balance.currency` / `cfg.base_ccy` after `cfg.resolve_for()`; caller `ccy != base_ccy` fails closed (`ACCOUNT_CCY_MISMATCH_FAIL_CLOSED`), preventing FX collapse to `1.0`. Caller foreign `quote_ccy != base_ccy` on instruments lacking `instrument_specs.quote_ccy` fails closed (`INSTRUMENT_QUOTE_CCY_UNSPECIFIED_FAIL_CLOSED`), preventing leverage shrinkage via configured FX tables.
- **In-Flight `REDUCE_ONLY` Exit Reservations (`reservation.py`, `rules.py`, `gate.py`)**: Allowed `reduce_only=True` exits now persist `kind="REDUCE_ONLY"` reservations (recording both `quantity` and `notional_base` with `client_order_id` idempotency) and deduct active/confirmed exit reservations from remaining closable size across sequential, mixed-unit, and concurrent exit orders — without consuming entry slots or inflating entry leverage.
- **Mandatory `reduce_only` Size Verification, Limit Price Deviation & Dedicated Rate Limit (`rules.py`, `config.py`, `circuit_breaker.py`)**: Eliminated unverifiable `quantity`/`notional` fallthrough (`REDUCE_ONLY_SIZE_UNVERIFIABLE_FAIL_CLOSED`), applied `PriceDeviationRule` to limit exits (`entry_price > 0`), and added an independent sliding-window exit rate bucket (`max_reduce_orders_per_minute`, never trapped by entry rate limits).
- **Non-Expiring Confirmed Fill Reservations (`reservation.py`, `config.py`, `gate.py`)**: Added `expire_confirmed_reservations_on_ttl=False` (default). `FILLED_PENDING_SNAPSHOT` reservations no longer silently vanish on TTL expiry; they settle ONLY when `status.captured_at >= confirmed_at` or via explicit operator `release_reservation()`, surfacing `snapshot_overdue=True` and `atlas_gate_overdue_confirmed_reservations` in `/metrics` and `/health`.
- **Multi-Currency Equity Priority & HTTP Decorator Passthrough (`gate.py`, `mixin.py`)**: `_live_equity()` now prefers account summary totals (`equity` / `total_wallet_balance`) and strictly matches `base_ccy` when falling back to `assets`; HTTP `@atlas_guard` now forwards `quote_ccy` identically to in-process mode.

### Tests
- Added `tests/test_security_pocs_v22.py` (10 new PoC regression tests, bringing total suite to **45 tests**).

## [2.1.0] - 2026-12-25

Security & lifecycle hardening addressing every finding from two independent adversarial code audits of `v2.0.0`:

### Security Fixes
- **Authoritative FX Rate & Contract Multiplier Anti-Spoofing (`config.py`, `gate.py`, `rules.py`)**: Added `fx_rates`, `instrument_specs`, and `trust_request_fx_and_multiplier=False` (default). Callers can no longer pass tiny `fx_rate=0.0001` or `contract_multiplier` to shrink exposure or bypass single-order/leverage/risk caps (`FX_RATE_UNTRUSTED_OR_MISMATCH_FAIL_CLOSED`, `FX_RATE_UNAVAILABLE_FAIL_CLOSED`, `CONTRACT_MULTIPLIER_*_FAIL_CLOSED`).
- **Default-On Anti-Fat-Finger Reference Price Protection (`config.py`, `gate.py`, `rules.py`)**: Flipped `require_reference_price=True` and `trust_request_reference_price=False` by default. Missing `mark_price` (`REFERENCE_PRICE_MISSING_FAIL_CLOSED`) and caller-forged `mark_price` without authoritative `status.reference_prices` (`REFERENCE_PRICE_UNTRUSTED_FAIL_CLOSED`) are both denied by default; explicit opt-in tags audit receipts with `reference_price_source="REQUEST_UNTRUSTED"` / `OK_UNTRUSTED_REFERENCE`.
- **Two-Role HTTP Token Separation (`server.py`, `client.py`)**: Split `ATLAS_API_TOKEN` (trader/read-only) from `ATLAS_OPERATOR_TOKEN` (OMS/operator mutations: `confirm`, `release`, `outcome`, `reset`, `entry-pause`). Refuses startup if identical; fails closed with HTTP 403 if `ATLAS_OPERATOR_TOKEN` is unset.
- **Full-Fingerprint Idempotency (`reservation.py`, `gate.py`)**: `client_order_id` retries now verify a canonical SHA-256 `request_fingerprint` across ALL risk-relevant fields (`stop_price`, `entry_price`, `strategy_id`, `account_id`, `notional`, `fx_rate`, `contract_multiplier`, `config_sha256`, etc.) and re-check `EntryPauseRule` & `AccountCircuitBreakerRule` before returning `IDEMPOTENT_ALLOW`.
- **Anti-Self-Unlock Latched Breakers & Gateway-Computed Daily PnL (`circuit_breaker.py`, `gate.py`, `account_reset.py`)**: Gateway tracks `day_start_equity` per configurable trading day (`trading_day_utc_offset_hours`, `trading_day_rollover_hour`) to compute daily loss independently of self-reported `pnl_pct`. Once `daily_loss_halted` or `drawdown_halted` trips, positive `pnl_pct` can never clear it; drawdown halts stay explicitly latched until an audited operator reset (`atlas-account-reset` CLI or `POST /api/v1/account-state/reset`).
- **Consecutive-Loss Cooldown Auto-Recovery (`circuit_breaker.py`, `rules.py`)**: Expired timed cooldowns (`now >= cooldown_until`) now automatically clear `cooldown_until` and reset `consecutive_losses = 0` so trading resumes cleanly without permanent lockup.
- **Snapshot-Gated Reservation Confirm & TTL Invariant (`reservation.py`, `config.py`, `gate.py`)**: `confirm_reservation()` transitions reservations to `FILLED_PENDING_SNAPSHOT` and keeps counting quota until an authoritative snapshot arrives with `status.captured_at >= confirmed_at`. Enforced `reservation_ttl_seconds >= context_max_age_seconds` (defaults: `120s` / `60s`) when live context + reservations are enabled.
- **Honest Hyperliquid Read-Only Adapter (`examples/hyperliquid_readonly_adapter.py`)**: Removed fabricated `"news"` freshness (`"news": None` — fails closed unless paired with `--standalone-rules-only` or a real news feed) and enforced full protective stop-order quantity coverage (`sum(stop.sz) >= 99.9% * abs(szi)` or `isPositionTpsl=True`).

### Added & Improved
- **Verified `reduce_only` Exit Path (`rules.py`, `gate.py`, `client.py`, `mixin.py`)**: Legitimate closing/de-risking orders verified against live opposite-side open positions (and non-flipping size) bypass entry caps, `entry_pause`, and circuit breakers; fake `reduce_only=True` orders without matching open positions fail closed.
- **Durable State Writes & Lock-Free Context Fetch (`reservation.py`, `circuit_breaker.py`, `gate.py`)**: Enabled `fsync_state=True` by default on reservation & account-state persistence, and moved `context_provider()` execution outside `_serialized_state_guard()`.
- **SDK Lifecycle (`mixin.py`)**: Auto-generates `client_order_id` in `AtlasGuardMixin` and `@atlas_guard`; added in-process `@atlas_guard(gate=...)` mode with automatic reservation rollback on broker exception.
- **Adversarial PoC Regression Suite (`tests/test_security_pocs_v21.py`)**: Expanded suite from 23 -> 35 unit/concurrency/fuzz/PoC tests.

## [2.0.0] - 2026-12-25

Initial standalone modular SDK extraction (`atlas-risk-guard`) with atomic in-flight quota reservations, account circuit breakers, anti-fat-finger rules, complete loss/instrument model, pluggable 14-rule pipeline, and cross-platform timed locks.
