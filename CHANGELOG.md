# Changelog

## [2.0.0] - 2026-12-25

Complete modular architecture overhaul & lean repository extraction from `atlas-risk-cockpit` (`v1.6.1`):

### Added
- **Atomic In-Flight Quota Reservations (`reservation.py`)**: Serialized `evaluate + reserve` lock eliminating multi-thread & multi-process TOCTOU exposure bypasses; `client_order_id` idempotency & conflict detection; TTL expiry; HTTP endpoints `GET /api/v1/reservations` and `POST /api/v1/reservations/{id}/{confirm,release}`.
- **Account-Level Circuit Breakers (`circuit_breaker.py`)**: Daily realized/unrealized loss ceiling (`max_daily_loss_pct`), high-water-mark drawdown halt (`max_drawdown_pct`), consecutive-loss cooldown (`max_consecutive_losses`), and `POST /api/v1/account-state/outcome`.
- **Anti-Fat-Finger & Anti-Runaway AI Agent Rules (`rules.py`)**: `PriceDeviationRule` (vs `mark_price` / `status.reference_prices`), `MaxOrderNotionalRule` (absolute + equity-ratio caps), and `OrderRateLimitRule` (per-account/strategy sliding 60s window).
- **Complete Loss & Instrument Model (`models.py`, `loss_model.py`)**: Explicit `InstrumentId(venue, symbol, asset_class)` preserving `.SS`/`.SZ`/`.HK` suffixes (eliminating cross-venue & `GOLD` collisions); currency-agnostic `notional`/`equity`/`ccy`/`fx_rate`; `contract_multiplier` with `>1%` cross-check (`NOTIONAL_MULTIPLIER_MISMATCH`); `estimated_fee_bps`, `estimated_slippage_bps`, and `gap_risk_multiplier`.
- **Pluggable `Rule` Architecture (`rules.py`, `gate.py`)**: Decomposed monolithic `evaluate()` into 14 discrete, unit-testable `Rule` classes + custom rule registration and a single unified receipt builder.
- **Real Zero-Key Read-Only Broker Reconciler (`examples/hyperliquid_readonly_adapter.py`)**: Queries Hyperliquid public `/info` (`clearinghouseState` + `frontendOpenOrders`) to reconcile actual on-chain positions and trigger stop orders into atomic `broker_context.json`.
- **Modular Test Suite + Property & Fuzz Tests (`tests/`)**: Split into 7 focused test modules covering 16-thread & 4-process TOCTOU races, HTTP input fuzzing, and property-based invariants (Hypothesis + deterministic stdlib fallback) with a `>=85%` CI coverage gate.

### Fixed
- **Macro Keyword False Positives**: Replaced substring matching with word-boundary regex (`\bFED\b`), eliminating false triggers like `"FEDEX earnings"`.
- **Cross-Platform Lock Consistency (`locking.py`)**: Unified Windows (`msvcrt.LK_NBLCK`) and POSIX (`fcntl.LOCK_EX | LOCK_NB`) locks with identical bounded timeout behavior (`TimeoutError`).
- **Removed Private Ticker Tables**: Eliminated hardcoded private symbols from core SDK; sector grouping is now 100% config-driven via `sector_map`.
- **Undirected Open-Position Stops**: `check_open_position_stop()` now requires explicit direction when `mark_price` is present (Fail-Closed).
- **Lean SDK Packaging**: Separated pure-Python `atlas-risk-guard` SDK (< 300 KB) from web console media assets, landing pages, and mobile clients.
