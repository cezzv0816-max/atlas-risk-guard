# Architecture (`atlas-risk-guard v2.4.0`)

## Module Layout

| Module | Responsibility |
|---|---|
| `models.py` | `InstrumentId(venue, symbol, asset_class)`, `RiskCheck`, `LossCalculation`, `EvaluationContext`, timestamp & numeric helpers |
| `config.py` | Strict Fail-Closed `GateConfig` with authoritative `fx_rates`, `instrument_specs`, `sector_map`, `symbol_exchange_filters`, trading-day rollover/timezone, `reservation_ttl_seconds >= context_max_age_seconds` invariant, and `params_by` |
| `locking.py` | Unified cross-platform timed exclusive file lock (`msvcrt.LK_NBLCK` on Windows, `fcntl.LOCK_EX \| LOCK_NB` on POSIX — both honor bounded `timeout_s`) |
| `loss_model.py` | Non-weakening `step_size` / `min_notional` round-up, authoritative `contract_multiplier` & `fx_rate`, `estimated_fee_bps`, `estimated_slippage_bps`, `gap_risk_multiplier` |
| `reservation.py` | `ReservationLedger`: durable `fsync=True` TTL reservations, `FILLED_PENDING_SNAPSHOT` snapshot-gated confirm, and full-fingerprint `client_order_id` idempotency/conflict detection |
| `circuit_breaker.py` | `AccountRiskStateStore`: gateway-computed daily loss vs `day_start_equity` across configurable trading days, latched daily/drawdown halts (anti-self-unlock), auto-recovering consecutive-loss cooldown, 60s sliding-window rate limiter, `fsync=True` |
| `account_reset.py` | Local CLI (`atlas-account-reset`) for explicitly unlocking latched circuit breakers with a mandatory reason logged to the hash-chained audit trail |
| `rules.py` | `Rule` protocol, 14 discrete Fail-Closed rule classes, and `verify_reduce_only_order()` for verified exit/de-risking orders |
| `audit.py` | Timed cross-process locked `O_APPEND + os.fsync()` JSONL audit chain with `config_sha256`, optional `HMAC-SHA256`, and strict genesis verification |
| `gate.py` | `PreTradeRiskGate` orchestrator: lock-free `context_provider()` fetch + serialized evaluation/reservation lock, unified receipt builder, pluggable rule registry, Prometheus `/metrics` |
| `server.py` | Authenticated production HTTP server (`atlas-gate-server`) enforcing split Trader (`ATLAS_API_TOKEN`) vs Operator (`ATLAS_OPERATOR_TOKEN`) roles |
| `client.py`, `mixin.py` | Zero-dep HTTP client (role-split headers), Freqtrade `AtlasGuardMixin`, and `@atlas_guard` decorator (supports direct in-process `gate=` with automatic exception rollback) |
| `mcp_server.py` | Zero-dep least-privilege MCP JSON-RPC 2.0 stdio server (`atlas-mcp-server`) & `guard_tool_call()` wrapper (excludes operator unlock mutations) |
| `redteam_demo.py` | Zero-API-key live red-team verification CLI (`atlas-redteam-demo`) executing 1 baseline order + 6 real exploit attempts + audit chain check |
| `skills/atlas-risk-guard/` | Agent Skills open-standard package (`SKILL.md` + `references/security-invariants.md`) installable via `npx skills add cezzv0816-max/atlas-risk-guard` |

## Lock-Free Context Fetch & Snapshot-Gated Reservation State Machine

```
Caller -> evaluate(order)
  ├── 0. Call `context_provider()` OUTSIDE the state lock (slow broker I/O never stalls unrelated orders)
  └── Acquire thread lock + timed_file_lock(gate_state.lock)
        1. Validate config & entry_pause (SYSTEM_ERROR on corruption)
        2. Prune expired `ACTIVE` reservations AND settle `FILLED_PENDING_SNAPSHOT` entries
           ONLY when `status.captured_at >= confirmed_at`
        3. Verify authoritative `instrument_specs` / `fx_rates` / `reference_prices` (reject caller spoofing)
        4. If `reduce_only=True`:
             - Verify matching opposite-side open position and non-flipping size
             - Allow genuine exits even during entry_pause / circuit-breaker halts (no new slot reserved)
        5. Check `client_order_id` idempotency against full canonical SHA-256 `request_fingerprint`:
             - Mismatched stop/entry/strategy/notional/config -> DENY (`DUPLICATE_CLIENT_ORDER_ID_CONFLICT`)
             - Identical fingerprint -> re-check EntryPause & CircuitBreakers; if clear -> `IDEMPOTENT_ALLOW`
        6. Run ordered `Rule` pipeline (14 default rules + custom rules)
        7. If decision == ALLOW and not dry_run:
             - Atomically persist (`fsync=True`) new `ACTIVE` reservation with `ttl_seconds`
             - Record order timestamp & update HWM / day_start_equity
        8. Append fsynced SHA-256/HMAC audit record
             - On audit write failure -> rollback reservation & return SYSTEM_ERROR (Fail-Closed)
  └── Release lock
```

Lifecycle transitions:
- **Order filled**: OMS/operator (`ATLAS_OPERATOR_TOKEN`) calls `confirm_reservation(id)` -> marks `FILLED_PENDING_SNAPSHOT` (`confirmed_at = now`). By default (`expire_confirmed_reservations_on_ttl=False`), confirmed fills NEVER silently expire on TTL timeout — quota stays held until the broker snapshot catches up (`status.captured_at >= confirmed_at`) or an operator explicitly calls `release_reservation()`, surfacing `snapshot_overdue=True` and `atlas_gate_overdue_confirmed_reservations` in `/metrics` if the snapshot lags past TTL.
- **Verified `reduce_only` exit**: reserves `kind="REDUCE_ONLY"` exit quota (both `quantity` and `notional_base`, deducted from remaining closable open size on subsequent sequential/concurrent exits, without consuming entry slots or entry leverage), enforces mandatory size verification, limit-exit `PriceDeviationRule`, and a dedicated exit rate limit (`max_reduce_orders_per_minute`).
- **Order rejected/cancelled**: OMS/operator (`ATLAS_OPERATOR_TOKEN`) calls `release_reservation(id)` -> frees `ACTIVE` quota immediately. (In-process `@atlas_guard(gate=...)` automatically rolls back if the wrapped broker function raises.)
- **Caller crash**: `ACTIVE` reservation auto-expires cleanly after `reservation_ttl_seconds` (validated `>= context_max_age_seconds` when live context is enabled).

## Loss Model Formula

Given `entry_price`, `stop_price`, authoritative `contract_multiplier`, authoritative `fx_rate`, `quantity` / `notional`:

1. Reject any caller `fx_rate` or `contract_multiplier` that disagrees with or attempts to weaken `config.fx_rates` / `config.instrument_specs` / `status.fx_rates` (`FX_RATE_UNTRUSTED_OR_MISMATCH_FAIL_CLOSED`, `CONTRACT_MULTIPLIER_*_FAIL_CLOSED`).
2. If both `quantity` and `notional` are supplied and differ from `abs(quantity) * contract_multiplier * entry_price` by `> 1%`, reject with `NOTIONAL_MULTIPLIER_MISMATCH`.
3. Compute `effective_notional_quote` under configured exchange filters AND request `step_size`/`min_notional`, taking the **maximum** (`>=` both).
4. Convert to account base currency: `effective_notional_base = effective_notional_quote * fx_rate`.
5. Worst-case effective stop distance:
   `effective_stop_pct = stop_pct * gap_risk_multiplier + (estimated_fee_bps + estimated_slippage_bps) / 100`.
6. Projected account loss %:
   `projected_loss_pct = (effective_notional_base * (effective_stop_pct / 100)) / equity_base * 100`.
