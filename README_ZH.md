# Atlas Risk Guard (`v2.5.0`)

<p align="left">
  <a href="https://github.com/cezzv0816-max/atlas-risk-guard/actions/workflows/ci.yml"><img src="https://github.com/cezzv0816-max/atlas-risk-guard/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <a href="https://github.com/cezzv0816-max/atlas-risk-guard/actions/workflows/codeql.yml"><img src="https://github.com/cezzv0816-max/atlas-risk-guard/actions/workflows/codeql.yml/badge.svg" alt="CodeQL SAST" /></a>
  <a href="https://pypi.org/project/atlas-risk-guard/"><img src="https://img.shields.io/pypi/v/atlas-risk-guard?style=flat-square&amp;color=2ea043&amp;label=PyPI" alt="PyPI Version" /></a>
  <img src="https://img.shields.io/badge/Python-3.10%2B%20零依赖-3776ab?style=flat-square" alt="Python 3.10+ Zero Dependencies" />
  <img src="https://img.shields.io/badge/Coverage-89%25%20%28gate%20%E2%89%A585%25%29-2ea043?style=flat-square" alt="Coverage 89%" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-0969da?style=flat-square" alt="MIT License" /></a>
  <a href="https://glama.ai/mcp/servers/cezzv0816-max/atlas-risk-guard"><img src="https://glama.ai/mcp/servers/cezzv0816-max/atlas-risk-guard/badges/score.svg" alt="Glama MCP A级评分" height="20" /></a>
  <a href="https://deepwiki.com/cezzv0816-max/atlas-risk-guard"><img src="https://img.shields.io/badge/DeepWiki-架构文档-4c9aff?style=flat-square" alt="DeepWiki" /></a>
</p>

**面向“不可信策略与 AI 交易 Agent”的零依赖、确定性发单前断路器内核**——*绝不用概率模型给概率模型当刹车*（Python 3.10+ 标准库，MIT 协议）。

[English](./README.md) · [架构设计](./ARCHITECTURE.md) · [Agent Skill (`SKILL.md`)](./skills/atlas-risk-guard/SKILL.md) · [MCP 与大项目集成](./integrations/README.md) · [只读券商适配器](./adapters/README.md) · [安全与威胁模型](./SECURITY.md) · [AI 接入规范 (`llms.txt`)](./llms.txt) · [更新日志](./CHANGELOG.md) · [配套可视化驾驶舱](https://github.com/cezzv0816-max/atlas-risk-cockpit)

> **定位**：可嵌入进程内或通过双角色认证本地 HTTP 运行的**确定性下单前断路器与双向快照闭环预占内核**。按**“策略 / LLM Agent 代码本身不可信”**的前提设计：幻觉价格、伪造 `ccy`/`quote_ccy`/`fx_rate`/`contract_multiplier`、死循环刷单、重复/并发平仓反手、快照过期或状态损坏一律默认拒单，并留存防篡改哈希审计链。适用于 **AI/LLM 交易 Agent**、**Prop Firm 自营考核（FTMO/Topstep/Apex）** 及 **多策略 Python 实盘小团队**（Freqtrade/CCXT/Hyperliquid/IBKR/MT5/VnPy）。**不是**交易策略，**不替代**交易所原生止损或 OMS，也**不承诺**任何盈利表现。

<p align="center">
  <img src="./docs/redteam-demo.png" alt="Atlas Risk Guard v2.4.0 免 API Key 实时红队演示 — 93ms 拦死 6 种 AI 与机器人绕过" width="92%" />
</p>

---

## 10 秒免 API Key 体验（零依赖，直接看 6 种 AI 绕过当场拦死）

```bash
# 1. 一行命令现场重放 6 种真实红队攻击（伪造参考价/币种8倍杠杆/16线程抢跑/重复平仓反手/MCP越权自解锁/过期快照+取整绕过）：
pip install atlas-risk-guard && atlas-redteam-demo

# 2. 零依赖透明 MCP 防火墙代理（无侵入包住 alpaca-mcp-server / Hyperliquid / Binance 等任意下单 MCP，防提示词注入绕过）：
atlas-mcp-proxy --self-test

# 3. 两行命令安装 Claude Code 原生插件（PreToolUse exit 2 硬拦截墙 + Skill + MCP）：
claude plugin marketplace add cezzv0816-max/atlas-risk-guard
claude plugin install atlas-risk-guard@atlas-risk-guard

# 4. 或一行安装通用 Agent Skill（适配 Claude Code / Cursor / Codex / Antigravity）：
npx skills add cezzv0816-max/atlas-risk-guard
```

> **物理不可绕过（`v2.5.0`）**：`atlas-mcp-proxy` 在 JSON-RPC 管道中间强行截停下单工具并剥离提现/自解锁工具（详见 [`integrations/alpaca_mcp_proxy_recipe.md`](./integrations/alpaca_mcp_proxy_recipe.md)）；`atlas-claude-hook` 在 Claude Code `PreToolUse` 层对风险违规与缺失上下文直接 `exit 2` 硬拒单。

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

## `v2.5.0` 核心能力

1. **双向快照闭环预占（开仓 `ENTRY` + 平仓 `REDUCE_ONLY`）+ 确认成交永不静默过期**：
   - `context_provider()` 在锁外执行避免慢 I/O 阻塞；评估与 `fsync=True` 预占在串行锁内原子完成（通过 16 线程 & 4 进程并发 TOCTOU 压力测试）。
   - `confirm_reservation()` 将预占转为 `FILLED_PENDING_SNAPSHOT`；默认 `expire_confirmed_reservations_on_ttl=False`，已确认成交**绝不因 TTL 到期静默清零**，仅在权威快照 `status.captured_at >= confirmed_at` 追平或运维显式释放后结清，超时则在 `/health` 与 `/metrics` 暴露 `atlas_gate_overdue_confirmed_reservations` 告警。
   - `client_order_id` 校验全量风控参数 SHA-256 指纹（含 `stop_price`、`entry_price`、`strategy_id`、`ccy`/`quote_ccy`、`config_sha256`），开仓重放前仍重检暂停开关与熔断状态。
   - **`reduce_only=True` 退出单完整闭环**：同样落盘 `kind="REDUCE_ONLY"` 在途退出预占并在核验时扣减剩余可平数量与名义金额（防重复或并发平仓反手开裸仓），强制规模必检（`REDUCE_ONLY_SIZE_UNVERIFIABLE_FAIL_CLOSED`）、限价退出单执行价格偏离保护与独立频控（`max_reduce_orders_per_minute`），同时跳过开仓上限、暂停与熔断。
2. **双角色 Token 权限分离 + 防自解锁熔断**：
   - `ATLAS_API_TOKEN`（交易端/只读）与 `ATLAS_OPERATOR_TOKEN`（OMS/运维端：`confirm`/`release`/`outcome`/`reset`）强制分离；相同则拒绝启动，未配置运维 Token 则写端点默认 403。
   - 网关直接基于可配置交易日时区与切日时间（如国内期货 21:00 夜盘切日）的 `day_start_equity` 计算日内亏损；日内亏损与 HWM 回撤一旦触发即显式锁存，正 `pnl_pct` 永不能解锁；连亏冷却到期自动恢复；回撤锁存须通过写审计链的 `atlas-account-reset` 人工解除。
3. **防伪造币种 / 汇率 / 合约乘数 / 参考价与完整亏损模型**：
   - 账户本位币 `ccy` 由权威配置/快照锁定（禁止调用方传 `ccy` 坍缩汇率为 `1.0`）；非本位币 `quote_ccy` 必须在权威 `instrument_specs` 中声明，否则直接拒单（`INSTRUMENT_QUOTE_CCY_UNSPECIFIED_FAIL_CLOSED`），彻底堵死借合法汇率表缩小杠杆的绕过路径；`_live_equity` 优先汇总净值并严格匹配本位币。
   - 防乌龙指默认开启（`require_reference_price=True`、`trust_request_reference_price=False`），缺参考价或无权威报价源时自报 `mark_price` 一律 Fail-Closed。
   - 显式 `InstrumentId(venue, symbol, asset_class)` 保留 `.SS`/`.SZ`/`.HK`，零内置私有板块表。
4. **诚实的只读券商对账适配器矩阵（[`adapters/`](./adapters/README.md)）**：
   - 全套适配器均严格只读（绝不索取下单/提现权限），统一校验交易所挂单止损累计覆盖率 `>= 99.9%`，绝不伪造新鲜新闻时间戳（显式输出 `news: None`）：
     - **Binance USD-M 永续**：[`adapters/binance_usdm_readonly.py`](./adapters/binance_usdm_readonly.py)（零依赖标准库，`USDT` 账户对齐 `base_ccy="USDT"`）
     - **Bybit V5 统一账户**：[`adapters/bybit_v5_readonly.py`](./adapters/bybit_v5_readonly.py)（零依赖标准库，同时核验持仓 `Full stopLoss` 与条件止损单）
     - **Hyperliquid 链上永续**：[`examples/hyperliquid_readonly_adapter.py`](./examples/hyperliquid_readonly_adapter.py)（零密钥零依赖，`USDC` 账户对齐 `base_ccy="USDC"`）
     - **Interactive Brokers (IBKR)**：[`adapters/ibkr_readonly.py`](./adapters/ibkr_readonly.py)（`readonly=True` + 自动导出 `contract_multiplier`）
     - **MetaTrader 5 (外汇 / Prop Firm)**：[`adapters/mt5_readonly.py`](./adapters/mt5_readonly.py)（校验原单 `pos.sl` + 自动导出合约乘数）
5. **不可绕过的透明 MCP 代理、Claude Code 插件与大项目生态桥接（[`integrations/`](./integrations/README.md)）**：
   - **`atlas-mcp-proxy`**（零依赖透明 MCP stdio 防火墙代理）：无侵入包住 `alpacahq/alpaca-mcp-server` / Hyperliquid / Binance / CCXT 等任意下游券商 MCP——只读工具透传、提现/越权工具从 `tools/list` 剥离并硬拒绝、下单工具在管道内强制过 14 条规则与快照预占（下游成功自动 `confirm`，报错自动回滚；拒绝 JSON-RPC 批处理夹带与无 `id` 盲发）。
   - **Claude Code 原生插件 + `atlas-claude-hook`**：`.claude-plugin/` + `hooks/hooks.json` 原生接入 `PreToolUse`，普通代码工具 `<5ms` 放行，下单工具违规或缺 `ATLAS_CONTEXT_FILE` 直接返回 `permissionDecision: "deny"` + `exit 2`。
   - **`atlas-mcp-server`**（最小权限 MCP 服务端）：仅暴露 `check_pre_trade_order`、`get_gate_status`、`run_preflight_canary`；**刻意不暴露**熔断解锁、回报盈亏、释放预占或开关暂停等运维写操作。
   - **`guard_tool_call` + 4 套开箱桥接**：[`claude_code_desk_agent8.py`](./examples/claude_code_desk_agent8.py)（给 Claude Code / 多智能体交易台外挂非大模型 **Agent #8 机械刹车**，拦截 20x+滑点爆仓单、幻觉报价与重复平仓反手）、[`tradingagents_guard.py`](./integrations/tradingagents_guard.py)（适配 `TradingAgents` / `Kronos` 多智能体决策）、[`langgraph_openai_tool_guard.py`](./integrations/langgraph_openai_tool_guard.py)（LangGraph / OpenAI Agents SDK 工具护栏）、[`prop_firm_ftmo_guard.py`](./integrations/prop_firm_ftmo_guard.py)（FTMO / Topstep / Apex 自营考核防爆号缓冲预设）。

---

## 工程安全边界矩阵

| 代码已保证 | 需部署方自行配合 | 明确超出范围 / 不宣称 |
|---|---|---|
| 缺输入、缺/过期/未来偏移时间戳、伪造 `ccy`/`quote_ccy`/`mark_price`/`fx_rate`/`contract_multiplier`、部分覆盖/负数/反向在仓止损、配置或审计尾损坏一律 Fail-Closed | 通过 `--context-file` 运行 [`adapters/`](./adapters/README.md) 内置的 **5 个只读券商适配器**（Binance USD-M / Bybit V5 / Hyperliquid / IBKR / MT5，统一 `>=99.9%` 止损核验且 `news=None`），配合外部新闻源或 `--standalone-rules-only`（保留 **11/14** 条核心规则，仅关闭外部宏观/财报/新闻 3 层） | **不替代**交易所原生 `reduce-only` 止损或完整 OMS 订单状态机 |
| 锁外取快照 + `fsync_state=True` 串行预占、快照追平确认、全指纹幂等、核验型 `reduce_only`、双角色 Token 权限隔离 | 分别配置强随机 `ATLAS_API_TOKEN` 与 `ATLAS_OPERATOR_TOKEN`；跨机访问务必前置 Caddy/Nginx/Tailscale TLS | **不含**多机高可用（HA）、细粒度 RBAC 或四眼审批流 |
| 带超时跨进程锁 `O_APPEND + fsync` 审计链，绑定 `config_sha256`、创世头校验、人工解锁留痕与可选 `ATLAS_AUDIT_HMAC_KEY` | 配置带外 `ATLAS_AUDIT_HMAC_KEY` **并异机投递/外部锚定 `(last_seq, head_sha256)`** 以防删尾或本机 root 篡改 | **不提供**策略 alpha、实时滚动相关性估计或收益承诺 |

---

## 测试与压测

```bash
python -m unittest discover -s tests -v              # 60 项零依赖单测（含 CLI/HTTP/MCP/红队演示与 Skill 校验/并发 TOCTOU/Fuzz/审计 PoC/5 大适配器与 3 大生态桥接，CI 含 Hypothesis 共 62 项，覆盖率 ≥89%）
python examples/benchmark_gate.py                   # 本机延迟与吞吐实测
```

本机实测参考（Windows / Python 3.12 / NVMe 开启 `fsync`，具体随宿主机与磁盘变化）：

| 调用路径 | P50 | P95 / P99 | 吞吐 |
|---|---:|---:|---:|
| 进程内纯规则评估 | `0.45 ms` | — | — |
| 进程内完整 `evaluate + 预占 + fsync` | `1.83 ms` | `2.17 ms` / `2.32 ms` | `542 ops/s` |
| 本地 HTTP 串行（`atlas-gate-server`） | `5.70 ms` | `6.26 ms` / `16.23 ms` | `159 ops/s` |
| 本地 HTTP 4 线程并发 | `20.10 ms` | `21.22 ms` / `40.68 ms` | `185 ops/s` |

## 开源协议与官方支持
- **开源协议**：MIT（[`LICENSE`](./LICENSE)），核心风控内核、MCP 服务、Agent Skill 与只读适配器 100% 开源免费。
- **中文商业支持与赞助通道**：[官网（atlasrisk.top）](https://atlasrisk.top/) · [爱发电官方电铺（afdian.com/a/atlasC）](https://afdian.com/a/atlasC)（提供预打包自托管套件与 1 对 1 工程部署支持）。
