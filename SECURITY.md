# Security Policy & Threat Model (`v2.0.0`)

## Trust Assumptions
- **Strategy / AI agent code is treated as untrusted**: callers cannot downgrade `enforce` to `shadow`, weaken configured `step_size`/`min_notional`, spoof `open_positions` or `equity` when a `context_provider` is attached, or bypass slot/leverage limits via concurrent requests or order splitting.
- **Zero cloud custody**: `atlas-risk-guard` has zero runtime dependencies (`dependencies = []`) and never touches broker signing or withdrawal keys.

## HTTP Security Boundary (`atlas-gate-server`)
1. **Loopback default + mandatory auth off loopback**: Binds `127.0.0.1:8899` by default; refuses non-loopback bind unless BOTH `ATLAS_ALLOW_NON_LOOPBACK=1` and `ATLAS_API_TOKEN` are set. `docker-compose.yml` has no default token fallback.
2. **TLS off loopback**: `atlas-gate-server` speaks plain HTTP. Always front it with TLS (Caddy/Nginx/Tailscale) if accessed across a network so Bearer tokens never travel in cleartext.
3. **Browser CSRF & DNS-rebinding defenses**: Strict `Content-Type: application/json` (`415` on `text/plain` / form posts), `Origin` rejection (`403` on POST), and loopback `Host` allowlisting (`403`).
4. **CLI-only `entry_pause` mutation**: `POST /api/v1/entry-pause` returns `403` by default (use local CLI `atlas-entry-pause on/off`).

## Audit Log Threat Model
- **`LOCAL_HASH_CHAIN_ONLY` (default)**: Cross-process locked `O_APPEND + os.fsync()`, embeds `config_sha256`, enforces `first_seq == 1` (detects accidental edits, corruption, and head truncation). Does **not** stop a local attacker with write access from rewriting the entire file.
- **`HMAC_SHA256_AUTHENTICATED` (`ATLAS_AUDIT_HMAC_KEY`)**: Forging or rewriting entries requires the secret key. **Note on tail truncation**: deleting the last N lines of a local file leaves a valid prefix that passes local HMAC verification — ship audit logs off-host or anchor `(last_seq, head_sha256)` externally to detect tail truncation.

## Reporting Vulnerabilities
Open a GitHub Private Security Advisory on the repository; initial acknowledgement SLA is 48 hours.
