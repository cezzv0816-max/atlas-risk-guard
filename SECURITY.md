# Security Policy & Threat Model (`v2.4.0`)

## Trust Assumptions
- **Strategy / AI agent code is treated as untrusted**: callers cannot:
  - downgrade `enforce` to `shadow` (`allow_request_mode_override=False`),
  - weaken `step_size` / `min_notional` (strict non-weakening max),
  - shrink exposure via tiny `fx_rate`, `contract_multiplier`, spoofed account `ccy`, or foreign `quote_ccy` on unspecified instruments (`trust_request_fx_and_multiplier=False`),
  - rubber-stamp hallucinated entry or limit-exit prices with forged `mark_price` (`require_reference_price=True`, `trust_request_reference_price=False`),
  - spoof `open_positions` or `equity` when a `context_provider` is attached,
  - bypass rules by replaying a `client_order_id` with wider stops or a different `strategy_id` (full SHA-256 `request_fingerprint`),
  - bypass entry caps/halts by stamping `reduce_only=True` on an opening order or over-closing/flipping a position via repeated/concurrent `reduce_only` orders (`kind="REDUCE_ONLY"` exit reservations + mandatory size verification + exit rate limit),
  - unlock latched daily/drawdown halts or active cooldowns by injecting positive `pnl_pct` or calling operator endpoints with a trader token.
- **Zero cloud custody**: `atlas-risk-guard` has zero runtime dependencies (`dependencies = []`) and never touches broker signing or withdrawal keys.

## HTTP Security Boundary & Role Separation (`atlas-gate-server`)
1. **Two-Role Token Split (`ATLAS_API_TOKEN` vs `ATLAS_OPERATOR_TOKEN`)**:
   - `ATLAS_API_TOKEN` (trader / strategy role): allowed ONLY on `POST /api/v1/pre-trade-check` and read-only `GET` endpoints.
   - `ATLAS_OPERATOR_TOKEN` (OMS / operator role, MUST differ from `ATLAS_API_TOKEN` or server refuses startup): required for `POST /api/v1/reservations/{id}/{confirm,release}`, `POST /api/v1/account-state/{outcome,reset}`, and opt-in `POST /api/v1/entry-pause`. If `ATLAS_OPERATOR_TOKEN` is unset, those endpoints fail closed with **HTTP 403**.
2. **Loopback default + mandatory auth off loopback**: Binds `127.0.0.1:8899` by default; refuses non-loopback bind unless BOTH `ATLAS_ALLOW_NON_LOOPBACK=1` and `ATLAS_API_TOKEN` are set.
3. **TLS off loopback**: `atlas-gate-server` speaks plain HTTP. Always front it with TLS (Caddy/Nginx/Tailscale) if accessed across a network.
4. **Browser CSRF & DNS-rebinding defenses**: Strict `Content-Type: application/json` (`415` on `text/plain`), `Origin` rejection (`403` on POST), and loopback `Host` allowlisting (`403`).
5. **CLI-first operational controls**: `atlas-entry-pause` and `atlas-account-reset` mutate state atomically on disk and record manual circuit-breaker resets directly into the hash-chained audit log.

## Audit Log & State Durability Threat Model
- **Durable state (`fsync_state=True`)**: Reservation ledger and account circuit-breaker state both use atomic `tempfile + flush + os.fsync + os.replace`.
- **`LOCAL_HASH_CHAIN_ONLY` (default)**: Cross-process locked `O_APPEND + os.fsync()`, embeds `config_sha256`, enforces `first_seq == 1` (detects accidental edits, corruption, and head truncation). Does **not** stop a local attacker with write access from rewriting the entire file.
- **`HMAC_SHA256_AUTHENTICATED` (`ATLAS_AUDIT_HMAC_KEY`)**: Forging or rewriting entries requires the secret key. **Tail truncation caveat**: deleting the last N lines of a local file leaves a valid prefix that passes local HMAC verification — ship audit logs off-host or anchor `(last_seq, head_sha256)` externally.

## Reporting Vulnerabilities
Open a GitHub Private Security Advisory on the repository; initial acknowledgement SLA is 48 hours.
