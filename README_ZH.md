# Atlas Risk Guard (`v2.0.0`)

**零第三方运行时依赖的 Fail-Closed 本地交易前风控防火墙 SDK**（Python 3.10+ 标准库，MIT 协议）。

[English](./README.md) · [架构设计](./ARCHITECTURE.md) · [安全与威胁模型](./SECURITY.md) · [更新日志](./CHANGELOG.md)

> **定位**：可嵌入进程内或通过本地认证 HTTP 运行的**确定性下单前风控检查点与在途额度预占引擎**。按**“策略 / LLM 代码本身不可信”**的前提设计：缺输入、缺时间戳、快照过期、配置损坏、并发抢跑一律默认拒单。**不是**交易策略，**不替代**交易所原生止损或 OMS，也**不承诺**任何盈利表现。

---

## 20 行快速嵌入（纯进程内，零网络开销）

```python
from atlas_risk_guard import GateConfig, PreTradeRiskGate

gate = PreTradeRiskGate(
    data_dir="data",
    config=GateConfig.standalone_rules_only(mode="enforce", max_loss_per_trade_pct=1.0),
)

verdict = gate.evaluate({
    "account_id": "main", "strategy_id": "trend-4h", "client_order_id": "ord-001",
    "venue": "BINANCE", "symbol": "BTC/USDT", "asset_class": "crypto", "side": "LONG",
    "entry_price": 94200.0, "mark_price": 94150.0, "stop_price": 91400.0,
    "notional": 200.0, "equity": 1000.0, "ccy": "USD",
    "min_notional": 100.0, "step_size": 0.001, "open_positions": [],
})

if verdict["allow"]:
    resv_id = verdict["reservation"]["reservation_id"]
    # ... 向券商/交易所发单 ...
    gate.confirm_reservation(resv_id, account_id="main")  # 撤单/拒单则调 release_reservation()
```

---

## `v2.0.0` 核心能力

1. **原子化在途订单预占（根治并发 TOCTOU）**：
   - `evaluate()` 在单把串行锁内（线程锁 + Windows `msvcrt` / POSIX `fcntl` 统一带超时跨进程文件锁）原子完成校验与额度预占，后续并发单立即看到 `在仓持仓 + 在途预占`。
   - 支持 `client_order_id` 幂等重放（相同参数返回 `IDEMPOTENT_ALLOW` 不重复占槽；同 ID 改参数拒单 `DUPLICATE_CLIENT_ORDER_ID_CONFLICT`），支持 `confirm/release` 与 TTL 自动过期。
2. **账户级熔断 + 防乌龙指（专为实盘与 AI Agent 设计）**：
   - 日内最大亏损（`max_daily_loss_pct`）、高水位回撤熔断（`max_drawdown_pct`）、连亏冷却期（`max_consecutive_losses`）；
   - 价格偏离保护（vs `mark_price`）、单笔名义上限与净值比例上限、每分钟滑窗下单频控（阻止 LLM 死循环刷单）。
3. **完整亏损模型与显式标的标识**：
   - 币种无关字段 `notional` / `equity` / `ccy` / `fx_rate` + 期货 `contract_multiplier`（与调用方 `notional` 交叉核验防漏乘）+ 费率/滑点/跳空缓冲 + 非削弱 `step_size` / `min_notional` 向上凑整；
   - 显式 `InstrumentId(venue, symbol, asset_class)`，保留 `.SS` / `.SZ` / `.HK` 后缀不撞车，移除所有内置私有股票/币种表（纯 `sector_map` 配置驱动）。
4. **可插拔 14 条独立规则（`Rule` 协议）**：
   - 每条规则独立成类可单测/重排/扩展；宏观词匹配使用正则词边界 `\bFED\b`（`FEDEX` 不会误触发）；`status` 与 `news` 独立新鲜度校验，缺时间戳或未来偏移 `>60s` 直接拒单；含真实零密钥只读链上对账示例 [`examples/hyperliquid_readonly_adapter.py`](./examples/hyperliquid_readonly_adapter.py)。

---

## 工程安全边界矩阵

| 代码已保证 | 需部署方自行配合 | 明确超出范围 / 不宣称 |
|---|---|---|
| 缺输入、缺/过期/未来偏移时间戳、负数/反向/缺方向在仓止损、配置或审计尾损坏一律 Fail-Closed | 通过 `--context-file` 接入真实券商/新闻快照，或显式使用 `--standalone-rules-only` | **不替代**交易所原生 `reduce-only` 止损或完整 OMS 订单状态机 |
| `evaluate + reserve` 串行锁（通过 16 线程 & 4 进程并发 TOCTOU 测试）、防降级/防伪造/非削弱 `step_size` | 设置强随机 `ATLAS_API_TOKEN`；若跨机访问务必前置 Caddy/Nginx/Tailscale TLS | **不含**多机高可用（HA）、RBAC 或四眼审批流 |
| 带超时跨进程锁 `O_APPEND + fsync` 审计链，绑定 `config_sha256`、创世头校验与可选 `ATLAS_AUDIT_HMAC_KEY` | 配置带外 `ATLAS_AUDIT_HMAC_KEY` **并异机投递/外部锚定 `(last_seq, head_sha256)`** 以防删尾或本机 root 篡改 | **不提供**策略 alpha、实时滚动相关性估计或收益承诺 |

---

## 测试与压测

```bash
python -m unittest discover -s tests -v              # 零依赖全套单测 + 并发 TOCTOU + HTTP Fuzz + 性质测试
python examples/benchmark_gate.py                   # 本机延迟与吞吐实测
```

本机实测参考（Windows / Python 3.12 / NVMe 开启 `fsync`，具体随宿主机与磁盘变化）：

| 调用路径 | P50 | P95 / P99 | 吞吐 |
|---|---:|---:|---:|
| 进程内纯规则评估 | `0.40 ms` | — | — |
| 进程内完整 `evaluate + 预占 + fsync` | `1.77 ms` | `2.26 ms` / `3.18 ms` | `546 ops/s` |
| 本地 HTTP 串行（`atlas-gate-server`） | `4.90 ms` | `6.67 ms` / `16.07 ms` | `162 ops/s` |
| 本地 HTTP 4 线程并发 | `20.66 ms` | `23.43 ms` / `29.98 ms` | `191 ops/s` |

## 开源协议
MIT（[`LICENSE`](./LICENSE)）。
