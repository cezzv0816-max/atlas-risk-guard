# Atlas Risk Guard (`v2.1.0`)

**零第三方运行时依赖的 Fail-Closed 本地交易前风控防火墙 SDK**（Python 3.10+ 标准库，MIT 协议）。

[English](./README.md) · [架构设计](./ARCHITECTURE.md) · [安全与威胁模型](./SECURITY.md) · [更新日志](./CHANGELOG.md)

> **定位**：可嵌入进程内或通过双角色认证本地 HTTP 运行的**确定性下单前风控检查点与快照闭环在途额度预占引擎**。按**“策略 / LLM 代码本身不可信”**的前提设计：缺输入、伪造 `mark_price`/`fx_rate`/`contract_multiplier`、缺时间戳、快照过期、配置损坏、并发抢跑一律默认拒单。**不是**交易策略，**不替代**交易所原生止损或 OMS，也**不承诺**任何盈利表现。

---

## 25 行快速嵌入（纯进程内，零网络开销）

```python
from datetime import datetime, timezone
from atlas_risk_guard import GateConfig, PreTradeRiskGate

def broker_snapshot():
    now = datetime.now(timezone.utc).isoformat()
    return (
        {
            "captured_at": now,
            "reference_prices": {"BINANCE:BTC": 94150.0},
            "operator_summary": {"account_balance": {"equity": 1000.0}, "position_exposure": {"rows": []}},
        },
        {},
    )

gate = PreTradeRiskGate(
    data_dir="data",
    config=GateConfig.standalone_rules_only(mode="enforce", max_loss_per_trade_pct=1.0),
    context_provider=broker_snapshot,
)

verdict = gate.evaluate({
    "account_id": "main", "strategy_id": "trend-4h", "client_order_id": "ord-001",
    "venue": "BINANCE", "symbol": "BTC/USDT", "asset_class": "crypto", "side": "LONG",
    "entry_price": 94200.0, "stop_price": 91400.0, "notional": 200.0, "ccy": "USD",
    "min_notional": 100.0, "step_size": 0.001,
})
if verdict["allow"]:
    resv_id = verdict["reservation"]["reservation_id"]
    # ... 向券商/交易所发单 ...
    gate.confirm_reservation(resv_id, account_id="main")  # 标记 FILLED_PENDING_SNAPSHOT，直到快照追平
```

---

## `v2.1.0` 核心能力

1. **快照闭环预占 + 全字段指纹幂等 + 核验型 `reduce_only`**：
   - `context_provider()` 在锁外执行避免慢 I/O 阻塞；评估与 `fsync=True` 预占在串行锁内原子完成（通过 16 线程 & 4 进程并发 TOCTOU 压力测试）。
   - `confirm_reservation()` 将预占转为 `FILLED_PENDING_SNAPSHOT`，仅在权威快照 `status.captured_at >= confirmed_at` 追平后自动释放，且配置强制 `reservation_ttl_seconds >= context_max_age_seconds`（默认 `120s` / `60s`）。
   - `client_order_id` 校验全量风控参数 SHA-256 指纹（含 `stop_price`、`entry_price`、`strategy_id`、`config_sha256`），且重放前仍重检暂停开关与熔断状态。
   - `reduce_only=True` 须通过反向实盘持仓与不反手规模核验，通过后跳过开仓上限、暂停与熔断，防止平仓止损被锁死，同时彻底阻断伪造 `reduce_only` 绕过。
2. **双角色 Token 权限分离 + 防自解锁熔断**：
   - `ATLAS_API_TOKEN`（交易端/只读）与 `ATLAS_OPERATOR_TOKEN`（OMS/运维端：`confirm`/`release`/`outcome`/`reset`）强制分离；相同则拒绝启动，未配置运维 Token 则写端点默认 403。
   - 网关直接基于可配置交易日时区与切日时间（如国内期货 21:00 夜盘切日）的 `day_start_equity` 计算日内亏损；日内亏损与 HWM 回撤一旦触发即显式锁存，正 `pnl_pct` 永不能解锁；连亏冷却到期自动恢复；回撤锁存须通过写审计链的 `atlas-account-reset` 人工解除。
3. **防伪造汇率 / 合约乘数 / 参考价与完整亏损模型**：
   - `fx_rates` 与 `instrument_specs` 权威驱动（默认 `trust_request_fx_and_multiplier=False`），传入 `fx_rate=0.0001` 等缩水参数直接拒单。
   - 防乌龙指默认开启（`require_reference_price=True`、`trust_request_reference_price=False`），缺参考价或无权威报价源时自报 `mark_price` 一律 Fail-Closed。
   - 显式 `InstrumentId(venue, symbol, asset_class)` 保留 `.SS`/`.SZ`/`.HK`，零内置私有板块表。
4. **诚实的零密钥链上对账示例**：
   - [`examples/hyperliquid_readonly_adapter.py`](./examples/hyperliquid_readonly_adapter.py) 核验止损触发单累计 `sz >= 99.9%` 覆盖整仓，并显式输出 `news: None`（绝不伪造新鲜新闻时间戳）。

---

## 工程安全边界矩阵

| 代码已保证 | 需部署方自行配合 | 明确超出范围 / 不宣称 |
|---|---|---|
| 缺输入、缺/过期/未来偏移时间戳、伪造 `mark_price`/`fx_rate`/`contract_multiplier`、部分覆盖/负数/反向在仓止损、配置或审计尾损坏一律 Fail-Closed | 通过 `--context-file` 接入真实券商/行情/新闻快照，或显式使用 `--standalone-rules-only` | **不替代**交易所原生 `reduce-only` 止损或完整 OMS 订单状态机 |
| 锁外取快照 + `fsync_state=True` 串行预占、快照追平确认、全指纹幂等、核验型 `reduce_only`、双角色 Token 权限隔离 | 分别配置强随机 `ATLAS_API_TOKEN` 与 `ATLAS_OPERATOR_TOKEN`；跨机访问务必前置 Caddy/Nginx/Tailscale TLS | **不含**多机高可用（HA）、细粒度 RBAC 或四眼审批流 |
| 带超时跨进程锁 `O_APPEND + fsync` 审计链，绑定 `config_sha256`、创世头校验、人工解锁留痕与可选 `ATLAS_AUDIT_HMAC_KEY` | 配置带外 `ATLAS_AUDIT_HMAC_KEY` **并异机投递/外部锚定 `(last_seq, head_sha256)`** 以防删尾或本机 root 篡改 | **不提供**策略 alpha、实时滚动相关性估计或收益承诺 |

---

## 测试与压测

```bash
python -m unittest discover -s tests -v              # 35 项零依赖单测 + 并发 TOCTOU + HTTP Fuzz + 审计 PoC 回归
python examples/benchmark_gate.py                   # 本机延迟与吞吐实测
```

本机实测参考（Windows / Python 3.12 / NVMe 开启 `fsync`，具体随宿主机与磁盘变化）：

| 调用路径 | P50 | P95 / P99 | 吞吐 |
|---|---:|---:|---:|
| 进程内纯规则评估 | `0.45 ms` | — | — |
| 进程内完整 `evaluate + 预占 + fsync` | `1.83 ms` | `2.17 ms` / `2.32 ms` | `542 ops/s` |
| 本地 HTTP 串行（`atlas-gate-server`） | `5.70 ms` | `6.26 ms` / `16.23 ms` | `159 ops/s` |
| 本地 HTTP 4 线程并发 | `20.10 ms` | `21.22 ms` / `40.68 ms` | `185 ops/s` |

## 开源协议
MIT（[`LICENSE`](./LICENSE)）。
