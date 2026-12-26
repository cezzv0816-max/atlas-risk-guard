"""Atlas Risk Guard — Modular Fail-Closed Pre-Trade Risk Firewall SDK & MCP Server (zero runtime dependencies)."""
from ._version import __version__
from .audit import GENESIS_HASH, verify_audit_chain
from .audit_report import build_audit_report, render_html_report, render_markdown_report
from .circuit_breaker import AccountRiskStateStore, trading_day_key
from .claude_hook import evaluate_claude_pre_tool_use
from .client import AtlasGuardClient, RiskGateDenied
from .config import GateConfig, RULE_VERSION
from .entry_pause import (
    ENTRY_PAUSE_SCHEMA,
    REASON_ENTRY_PAUSE_ACTIVE,
    REASON_ENTRY_PAUSE_INVALID,
    read_entry_pause,
    write_entry_pause,
)
from .gate import PreTradeRiskGate, SCHEMA_VERSION
from .locking import timed_file_lock
from .loss_model import apply_exchange_rounding, compute_loss_projection
from .mcp_proxy import AtlasMcpFirewallProxy, extract_order_from_tool_args, match_tool_policy
from .mcp_server import AtlasMcpServer, MCP_PROTOCOL_VERSION, guard_tool_call
from .mixin import AtlasGuardMixin, atlas_guard
from .models import EvaluationContext, InstrumentId, LossCalculation, RiskCheck, normalize_symbol
from .preflight_canary import CANARY_SCHEMA, run_preflight_canary
from .redteam_demo import run_redteam_demo
from .reservation import ReservationLedger
from .rules import (
    AccountCircuitBreakerRule,
    AccountFreshnessAndCoverageRule,
    EarningsGuardRule,
    EntryPauseRule,
    InputSchemaRule,
    MacroCalendarRule,
    MaxOrderNotionalRule,
    NewsCatalystVetoRule,
    OrderRateLimitRule,
    PortfolioExposureRule,
    PriceDeviationRule,
    Rule,
    SingleTradeRiskBudgetRule,
    StopLossRule,
    StopWidthCeilingRule,
    default_rule_pipeline,
    verify_reduce_only_order,
)
from .server import create_production_server, make_json_file_context_provider

__all__ = [
    "__version__",
    "RULE_VERSION",
    "SCHEMA_VERSION",
    "GENESIS_HASH",
    "ENTRY_PAUSE_SCHEMA",
    "CANARY_SCHEMA",
    "REASON_ENTRY_PAUSE_ACTIVE",
    "REASON_ENTRY_PAUSE_INVALID",
    "GateConfig",
    "PreTradeRiskGate",
    "InstrumentId",
    "RiskCheck",
    "EvaluationContext",
    "LossCalculation",
    "Rule",
    "default_rule_pipeline",
    "InputSchemaRule",
    "StopLossRule",
    "StopWidthCeilingRule",
    "PriceDeviationRule",
    "MaxOrderNotionalRule",
    "OrderRateLimitRule",
    "AccountCircuitBreakerRule",
    "SingleTradeRiskBudgetRule",
    "AccountFreshnessAndCoverageRule",
    "PortfolioExposureRule",
    "MacroCalendarRule",
    "EarningsGuardRule",
    "NewsCatalystVetoRule",
    "EntryPauseRule",
    "verify_reduce_only_order",
    "ReservationLedger",
    "AccountRiskStateStore",
    "trading_day_key",
    "apply_exchange_rounding",
    "compute_loss_projection",
    "timed_file_lock",
    "normalize_symbol",
    "verify_audit_chain",
    "build_audit_report",
    "render_markdown_report",
    "render_html_report",
    "read_entry_pause",
    "write_entry_pause",
    "run_preflight_canary",
    "run_redteam_demo",
    "AtlasGuardClient",
    "AtlasGuardMixin",
    "RiskGateDenied",
    "atlas_guard",
    "AtlasMcpServer",
    "AtlasMcpFirewallProxy",
    "MCP_PROTOCOL_VERSION",
    "extract_order_from_tool_args",
    "match_tool_policy",
    "evaluate_claude_pre_tool_use",
    "guard_tool_call",
    "create_production_server",
    "make_json_file_context_provider",
]
