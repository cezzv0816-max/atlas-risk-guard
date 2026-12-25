# Architecture (`atlas-risk-guard v2.0.0`)

## Module Layout

| Module | Responsibility |
|---|---|
| `models.py` | `InstrumentId(venue, symbol, asset_class)`, `RiskCheck`, `LossCalculation`, `EvaluationContext`, timestamp & numeric helpers |
| `config.py` | Strict Fail-Closed `GateConfig` with pure-config `sector_map`, `symbol_exchange_filters`, circuit breakers, anti-fat-finger limits, and `params_by` scoped overrides |
| `locking.py` | Unified cross-platform timed exclusive file lock (`msvcrt.LK_NBLCK` on Windows, `fcntl.LOCK_EX \| LOCK_NB` on POSIX — both honor bounded `timeout_s`) |
| `loss_model.py` | Non-weakening `step_size` / `min_notional` round-up, `contract_multiplier`, `fx_rate`, `estimated_fee_bps`, `estimated_slippage_bps`, `gap_risk_multiplier` |
| `reservation.py` | `ReservationLedger`: atomic persisted / in-memory TTL quota reservations + `client_order_id` idempotency & conflict detection |
| `circuit_breaker.py` | `AccountRiskStateStore`: UTC daily PnL tracking, HWM drawdown, consecutive-loss cooldown, and per-`(account, strategy)` 60s sliding-window rate limiter |
| `rules.py` | `Rule` protocol + 14 discrete, unit-testable, composable rule classes |
| `audit.py` | Timed cross-process locked `O_APPEND + os.fsync()` JSONL audit chain with `config_sha256`, optional `HMAC-SHA256`, and strict genesis verification |
| `gate.py` | `PreTradeRiskGate` orchestrator: serialized evaluation + reservation lock, unified receipt builder, pluggable rule registry, Prometheus `/metrics` |
| `server.py` | Authenticated production HTTP server (`atlas-gate-server`) with strict security boundary & reservation/outcome endpoints |
| `client.py`, `mixin.py` | Zero-dep HTTP client, Freqtrade `AtlasGuardMixin`, and `@atlas_guard` decorator |

## TOCTOU Serialization & Reservation State Machine

```
Caller -> evaluate(order)
  └── Acquire thread lock + timed_file_lock(gate_state.lock)
        1. Validate config & entry_pause (SYSTEM_ERROR on corruption)
        2. Prune expired reservations (`expires_at <= now`)
        3. Check `client_order_id` idempotency:
             - identical active reservation -> return IDEMPOTENT_ALLOW (no extra slot/rate charge)
             - mismatched parameters        -> return DENY (DUPLICATE_CLIENT_ORDER_ID_CONFLICT)
        4. Assemble EvaluationContext (`open_positions + active_reservations`)
        5. Run ordered `Rule` pipeline (all 14 rules + custom rules)
        6. If decision == ALLOW and not dry_run:
             - Atomically persist new reservation with `ttl_seconds`
             - Record order timestamp & update HWM equity
        7. Append fsynced SHA-256/HMAC audit record
             - On audit write failure -> rollback reservation & return SYSTEM_ERROR (Fail-Closed)
  └── Release lock
```

Lifecycle completion:
- Broker fills order (and broker snapshot now reflects open position) -> caller invokes `confirm_reservation(reservation_id)` (`POST /api/v1/reservations/{id}/confirm`).
- Broker rejects/cancels order -> caller invokes `release_reservation(reservation_id)` (`POST /api/v1/reservations/{id}/release`).
- Caller crashes -> reservation auto-expires cleanly after `reservation_ttl_seconds`.

## Loss Model Formula

Given `entry_price`, `stop_price`, `contract_multiplier`, `fx_rate`, `quantity` / `notional`:

1. If both `quantity` and `notional` are supplied and differ from `abs(quantity) * contract_multiplier * entry_price` by `> 1%`, reject with `NOTIONAL_MULTIPLIER_MISMATCH`.
2. Compute `effective_notional_quote` under configured `symbol_exchange_filters` AND under request-supplied `step_size`/`min_notional`, taking the **maximum** (`>=` both) so callers cannot weaken configured exchange rounding.
3. Convert to account base currency: `effective_notional_base = effective_notional_quote * fx_rate`.
4. Worst-case effective stop distance:
   `effective_stop_pct = stop_pct * gap_risk_multiplier + (estimated_fee_bps + estimated_slippage_bps) / 100`.
5. Projected account loss %:
   `projected_loss_pct = (effective_notional_base * (effective_stop_pct / 100)) / equity_base * 100`.
