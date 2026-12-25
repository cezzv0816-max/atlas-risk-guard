# Changelog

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
