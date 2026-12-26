# Honest Read-Only Broker Reconcilers (`adapters/`)

Every reconciler in this directory adheres strictly to four security invariants:

1. **Read-Only Access Only**: Never requests order placement, margin modification, or withdrawal permissions (Hyperliquid requires **zero** keys; Binance & Bybit require read-only keys; IBKR connects with `readonly=True`; MT5 calls read-only getters).
2. **Full Stop-Order Coverage (`>= 99.9%`)**: A position only receives a non-null `exchange_stop_price` when exchange-resident protective stop orders cover at least `99.9%` of the open position size. Partial stops (e.g. `0.25` stop on a `1.0` position) intentionally emit `exchange_stop_price: null` so `PreTradeRiskGate` fails closed with `EXISTING_POSITION_UNPROTECTED`.
3. **Real Exchange Timestamps Only**: Never invents a fresh `captured_at` when exchange time is missing.
4. **Honest Unmonitored News (`"news": null`)**: These adapters monitor broker state ONLY and NEVER fabricate a fresh `"news"` timestamp. Run `atlas-gate-server` with `--standalone-rules-only` (explicitly disabling Macro/Earnings/News) OR merge an external authoritative calendar/news feed before enabling Layers 11–13.

| Adapter | Venue / Stack | Dependencies | Account Currency | Offline Self-Test |
|---|---|---|---|---|
| [`alpaca_readonly.py`](./alpaca_readonly.py) | Alpaca Markets (Paper & Live Equities / Crypto — pairs with `atlas-mcp-proxy -- alpaca-mcp-server`) | **Zero (stdlib)** | `USD` (align `base_ccy="USD"`) | `python adapters/alpaca_readonly.py --self-test` |
| [`binance_usdm_readonly.py`](./binance_usdm_readonly.py) | Binance USD-M Futures | **Zero (stdlib)** | `USDT` (align `base_ccy="USDT"`) | `python adapters/binance_usdm_readonly.py --self-test` |
| [`bybit_v5_readonly.py`](./bybit_v5_readonly.py) | Bybit V5 Unified Trading Account | **Zero (stdlib)** | `USDT` / `USDC` | `python adapters/bybit_v5_readonly.py --self-test` |
| [`../examples/hyperliquid_readonly_adapter.py`](../examples/hyperliquid_readonly_adapter.py) | Hyperliquid On-Chain Perps (zero keys) | **Zero (stdlib)** | `USDC` (align `base_ccy="USDC"`) | `python examples/hyperliquid_readonly_adapter.py --self-test` |
| [`ibkr_readonly.py`](./ibkr_readonly.py) | Interactive Brokers (`ib_async` / `ib_insync`, `readonly=True`) | Pure reconciler: zero; live: `ib_async` | Account native (`USD`/`EUR`/...) | `python adapters/ibkr_readonly.py --self-test` |
| [`mt5_readonly.py`](./mt5_readonly.py) | MetaTrader 5 (Forex / Gold CFD / FTMO / Topstep) | Pure reconciler: zero; live: `MetaTrader5` | Account native (`USD`/`EUR`/...) | `python adapters/mt5_readonly.py --self-test` |
