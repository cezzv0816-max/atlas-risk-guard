"""Zero-dependency HTTP client for Atlas Risk Guard v2.0 (stdlib only)."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from typing import Any
import urllib.error
import urllib.parse
import urllib.request


class RiskGateDenied(RuntimeError):
    """Raised by @atlas_guard(raise_on_deny=True) when a pre-trade check denies an order."""

    def __init__(self, verdict: dict[str, Any]):
        self.verdict = verdict
        codes = ", ".join(verdict.get("blocked_by") or [verdict.get("decision") or "DENY"])
        super().__init__(f"Atlas Risk Gate blocked order: {codes}")


class AtlasGuardClient:
    """Loopback HTTP client for `atlas-gate-server` with explicit Fail-Closed timeout contract."""

    def __init__(
        self,
        base_url: str | None = None,
        *,
        timeout: float = 1.0,
        fail_closed: bool = True,
        account_id: str = "default",
        strategy_id: str = "default",
        mode: str | None = None,
        api_token: str | None = None,
        operator_token: str | None = None,
    ):
        url = base_url or os.environ.get("ATLAS_URL", "http://127.0.0.1:8899")
        self.base_url = url.rstrip("/")
        self.timeout = max(0.05, float(timeout))
        self.fail_closed = bool(fail_closed)
        self.account_id = account_id
        self.strategy_id = strategy_id
        self.mode = mode
        tok = api_token if api_token is not None else os.environ.get("ATLAS_API_TOKEN")
        self.api_token = tok.strip() if isinstance(tok, str) and tok.strip() else None
        op_tok = operator_token if operator_token is not None else os.environ.get("ATLAS_OPERATOR_TOKEN")
        self.operator_token = op_tok.strip() if isinstance(op_tok, str) and op_tok.strip() else None

    def _headers(self, *, json_body: bool = False, use_operator_token: bool = False) -> dict[str, str]:
        hdrs = {"Accept": "application/json"}
        if json_body:
            hdrs["Content-Type"] = "application/json"
        tok = self.operator_token if use_operator_token else self.api_token
        if tok:
            hdrs["Authorization"] = f"Bearer {tok}"
        return hdrs

    def health(self) -> dict[str, Any]:
        req = urllib.request.Request(f"{self.base_url}/health", headers=self._headers(), method="GET")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            return {"ok": False, "status": "UNREACHABLE", "error": f"{type(exc).__name__}: {exc}"}

    def _degraded_verdict(self, symbol: str, side: str, err: Exception) -> dict[str, Any]:
        now_iso = datetime.now(timezone.utc).isoformat()
        detail = f"{type(err).__name__}: {err}"
        if self.fail_closed:
            return {
                "schema": "atlas_pre_trade_check_v2",
                "checked_at": now_iso,
                "account_id": self.account_id,
                "strategy_id": self.strategy_id,
                "symbol": symbol,
                "side": side,
                "allow": False,
                "would_block": True,
                "decision": "ERROR",
                "outcome_type": "SYSTEM_ERROR",
                "fail_mode": "fail_closed",
                "blocked_by": ["GATE_UNREACHABLE_FAIL_CLOSED"],
                "shadow_blocked_by": [],
                "violations": [{
                    "policy": "SYSTEM_TRANSPORT",
                    "code": "GATE_UNREACHABLE_FAIL_CLOSED",
                    "reason": detail,
                    "details": {"base_url": self.base_url, "timeout_seconds": self.timeout},
                }],
                "checks": [],
            }
        return {
            "schema": "atlas_pre_trade_check_v2",
            "checked_at": now_iso,
            "account_id": self.account_id,
            "strategy_id": self.strategy_id,
            "symbol": symbol,
            "side": side,
            "allow": True,
            "would_block": False,
            "decision": "FAIL_OPEN_ALLOW",
            "outcome_type": "SYSTEM_ERROR",
            "fail_mode": "fail_open",
            "blocked_by": [],
            "shadow_blocked_by": ["GATE_UNREACHABLE_FAIL_OPEN"],
            "violations": [{
                "policy": "SYSTEM_TRANSPORT",
                "code": "GATE_UNREACHABLE_FAIL_OPEN",
                "reason": detail,
                "details": {"base_url": self.base_url, "timeout_seconds": self.timeout},
            }],
            "checks": [],
        }

    def check(
        self,
        *,
        symbol: str,
        side: str,
        entry_price: float,
        stop_price: float,
        notional: float | None = None,
        equity: float | None = None,
        notional_usdt: float | None = None,
        equity_usdt: float | None = None,
        quantity: float | None = None,
        contract_multiplier: float | None = None,
        fx_rate: float | None = None,
        ccy: str | None = None,
        quote_ccy: str | None = None,
        venue: str | None = None,
        asset_class: str | None = None,
        mark_price: float | None = None,
        min_notional: float | None = None,
        step_size: float | None = None,
        client_order_id: str | None = None,
        reduce_only: bool = False,
        account_id: str | None = None,
        strategy_id: str | None = None,
        mode: str | None = None,
        open_positions: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        eff_notional = notional if notional is not None else notional_usdt
        eff_equity = equity if equity is not None else equity_usdt
        payload: dict[str, Any] = {
            "symbol": symbol,
            "side": side,
            "entry_price": entry_price,
            "stop_price": stop_price,
            "account_id": account_id or self.account_id,
            "strategy_id": strategy_id or self.strategy_id,
        }
        optional_fields = {
            "notional": eff_notional,
            "equity": eff_equity,
            "quantity": quantity,
            "contract_multiplier": contract_multiplier,
            "fx_rate": fx_rate,
            "ccy": ccy,
            "quote_ccy": quote_ccy,
            "venue": venue,
            "asset_class": asset_class,
            "mark_price": mark_price,
            "min_notional": min_notional,
            "step_size": step_size,
            "client_order_id": client_order_id,
            "reduce_only": True if reduce_only else None,
            "mode": mode or self.mode,
            "open_positions": open_positions,
        }
        for k, v in optional_fields.items():
            if v is not None:
                payload[k] = v

        req = urllib.request.Request(
            f"{self.base_url}/api/v1/pre-trade-check",
            data=json.dumps(payload).encode("utf-8"),
            headers=self._headers(json_body=True),
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                if not isinstance(body, dict) or "allow" not in body:
                    raise ValueError("Malformed gate response: missing 'allow'")
                return body
        except urllib.error.HTTPError as exc:
            try:
                body = json.loads(exc.read().decode("utf-8"))
                if isinstance(body, dict) and "allow" in body:
                    return body
            except Exception:
                pass
            return self._degraded_verdict(symbol, side, exc)
        except Exception as exc:
            return self._degraded_verdict(symbol, side, exc)

    def _post_simple(self, path: str, payload: dict[str, Any], *, use_operator_token: bool = True) -> dict[str, Any]:
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers=self._headers(json_body=True, use_operator_token=use_operator_token),
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def confirm_reservation(self, identifier: str, *, account_id: str | None = None) -> dict[str, Any]:
        q = urllib.parse.quote(identifier, safe="")
        return self._post_simple(
            f"/api/v1/reservations/{q}/confirm",
            {"account_id": account_id or self.account_id},
            use_operator_token=True,
        )

    def release_reservation(self, identifier: str, *, account_id: str | None = None) -> dict[str, Any]:
        q = urllib.parse.quote(identifier, safe="")
        return self._post_simple(
            f"/api/v1/reservations/{q}/release",
            {"account_id": account_id or self.account_id},
            use_operator_token=True,
        )

    def record_trade_outcome(
        self,
        *,
        pnl_pct: float,
        equity: float | None = None,
        account_id: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"account_id": account_id or self.account_id, "pnl_pct": pnl_pct}
        if equity is not None:
            body["equity"] = equity
        return self._post_simple("/api/v1/account-state/outcome", body, use_operator_token=True)

    def reset_account_circuit_breakers(
        self,
        *,
        reason: str,
        reset_hwm_to_equity: float | None = None,
        clear_daily_halt: bool = True,
        clear_drawdown_halt: bool = True,
        clear_cooldown: bool = True,
        operator: str = "http-operator",
        account_id: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "account_id": account_id or self.account_id,
            "reason": reason,
            "clear_daily_halt": clear_daily_halt,
            "clear_drawdown_halt": clear_drawdown_halt,
            "clear_cooldown": clear_cooldown,
            "operator": operator,
        }
        if reset_hwm_to_equity is not None:
            body["reset_hwm_to_equity"] = reset_hwm_to_equity
        return self._post_simple("/api/v1/account-state/reset", body, use_operator_token=True)
