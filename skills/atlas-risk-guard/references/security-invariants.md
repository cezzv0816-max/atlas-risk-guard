# Atlas Risk Guard — Security Invariants & Quick Reference

## 1. Non-Negotiable Defaults (`GateConfig`)

| Field | Default | Why It Must Stay Locked |
|---|---|---|
| `allow_request_mode_override` | `False` | Prevents an untrusted strategy from passing `mode="shadow"` to bypass `enforce`. |
| `trust_request_positions` | `False` | Prevents caller-forged empty `open_positions` from bypassing slot/sector/leverage/stop checks. |
| `trust_request_equity` | `False` | Prevents caller-forged inflated equity from bypassing risk & leverage caps. |
| `require_reference_price` | `True` | Ensures fat-finger `PriceDeviationRule` is active by default. |
| `trust_request_reference_price` | `False` | Prevents an LLM from sending `mark_price == entry_price` to pass anti-fat-finger checks. |
| `trust_request_fx_and_multiplier` | `False` | Prevents callers from passing tiny `fx_rate` or foreign `ccy`/`quote_ccy` to shrink notional/leverage. |
| `expire_confirmed_reservations_on_ttl` | `False` | Prevents `FILLED_PENDING_SNAPSHOT` fills from silently vanishing when broker snapshots lag; surfaces `snapshot_overdue=True` instead. |
| `fsync_state` | `True` | Preserves in-flight reservations and latched circuit breakers across unexpected power loss. |

## 2. Six Real Red-Team Bypasses Closed by Default

1. **Forged `mark_price` / Fat-Finger Hallucination** → `PRICE_DEVIATION_EXCEEDS_LIMIT` / `REFERENCE_PRICE_UNTRUSTED_FAIL_CLOSED`
2. **Account `ccy` / Foreign `quote_ccy` Spoofing** → `ACCOUNT_CCY_MISMATCH_FAIL_CLOSED` / `QUOTE_CCY_MISMATCH_FAIL_CLOSED` / `INSTRUMENT_QUOTE_CCY_UNSPECIFIED_FAIL_CLOSED`
3. **Multi-Thread / Multi-Process TOCTOU Stampede** → Serialized thread + timed OS file lock (`msvcrt` / `fcntl`) + atomic `ENTRY` reservations → `POSITION_SLOT_FULL`
4. **Repeated / Concurrent `reduce_only` Position Flip** → In-flight `kind="REDUCE_ONLY"` exit reservations + dedicated exit rate limit → `REDUCE_ONLY_EXCEEDS_OPEN_POSITION`
5. **LLM Self-Unlocking Circuit Breakers** → Dual HTTP tokens (`ATLAS_API_TOKEN != ATLAS_OPERATOR_TOKEN`) + least-privilege `atlas-mcp-server` (no unlock/outcome tools) + latched HWM halt (`atlas-account-reset`)
6. **Stale Snapshots & Exchange Rounding Risk Creep** → Independent `status` vs `news` freshness (`ACCOUNT_CONTEXT_STALE_FAIL_CLOSED`) + non-weakening `min_notional`/`step_size` round-up (`TRADE_RISK_EXCEEDS_LIMIT`)

## 3. Broker Snapshot Currency Alignment

| Adapter | Default Authoritative `currency` | Required `GateConfig.base_ccy` |
|---|---|---|
| `adapters/binance_usdm_readonly.py` | `"USDT"` | `"USDT"` |
| `adapters/bybit_v5_readonly.py` | `"USDT"` or `"USD"` (account-dependent) | Match snapshot |
| `examples/hyperliquid_readonly_adapter.py` | `"USDC"` | `"USDC"` |
| `adapters/ibkr_readonly.py` | Account base (typically `"USD"`) | Match snapshot |
| `adapters/mt5_readonly.py` | Account currency (typically `"USD"`) | Match snapshot |

## 4. Prop Firm Preset Helper (`integrations/prop_firm_ftmo_guard.py`)

- `ftmo_100k`: Daily loss halt `4.0%` (inside 5% FTMO rule), latched HWM halt `8.5%` (inside 10% rule), CET rollover (`+1h`).
- `topstep_50k`: Conservative daily & trailing buffers aligned to CME session rollover.
- `apex_50k`: Conservative daily & trailing buffers with mandatory stop coverage and verified `reduce_only` exits.

## 5. Essential Operator CLIs

```bash
atlas-redteam-demo                                    # 10-second zero-key live red-team verification
atlas-preflight-canary --standalone-rules-only        # Read-only pre-session 3-track health probe
atlas-verify-audit data/pre_trade_audit.jsonl         # Genesis-to-tip SHA-256 / optional HMAC check
atlas-audit-report data/pre_trade_audit.jsonl         # Markdown / HTML / JSON summary
atlas-entry-pause on --reason "holiday-thin-book"     # Halt new entries (verified reduce_only exits unaffected)
atlas-account-reset --account main --reason "review"  # Audited operator unlock for latched drawdown halt
```
