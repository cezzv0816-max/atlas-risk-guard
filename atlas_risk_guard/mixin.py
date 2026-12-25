"""Defensive strategy integration hooks: Freqtrade `AtlasGuardMixin` & `@atlas_guard` decorator (v2.0)."""
from __future__ import annotations

import functools
import inspect
import logging
from typing import Any, Callable

from .client import AtlasGuardClient, RiskGateDenied

_LOG = logging.getLogger(__name__)


class AtlasGuardMixin:
    """Drop-in Mixin for Freqtrade `IStrategy` subclasses (zero Freqtrade import required).

    `__init_subclass__` automatically wraps `confirm_trade_entry` so forgetting `super()`
    can never bypass the Fail-Closed pre-trade gate.
    """

    atlas_guard_url: str = "http://127.0.0.1:8899"
    atlas_guard_timeout: float = 1.0
    atlas_guard_fail_closed: bool = True
    atlas_guard_account_id: str = "default"
    atlas_guard_strategy_id: str | None = None
    atlas_guard_mode: str | None = None
    atlas_guard_api_token: str | None = None
    atlas_guard_venue: str | None = None
    atlas_guard_asset_class: str = "crypto"

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        user_fn = cls.__dict__.get("confirm_trade_entry")
        if user_fn is not None and not getattr(user_fn, "_atlas_guard_wrapped", False):
            @functools.wraps(user_fn)
            def _guarded_confirm(
                self,
                pair: str,
                order_type: str,
                amount: float,
                rate: float,
                time_in_force: str,
                current_time: Any,
                entry_tag: str | None,
                side: str,
                **kw: Any,
            ) -> bool:
                if not self._atlas_enforce_entry_gate(pair=pair, amount=amount, rate=rate, side=side):
                    return False
                return bool(
                    user_fn(self, pair, order_type, amount, rate, time_in_force, current_time, entry_tag, side, **kw)
                )

            _guarded_confirm._atlas_guard_wrapped = True  # type: ignore[attr-defined]
            cls.confirm_trade_entry = _guarded_confirm  # type: ignore[assignment]

    def _atlas_client(self) -> AtlasGuardClient:
        client = getattr(self, "_atlas_guard_client_instance", None)
        if client is None:
            client = AtlasGuardClient(
                base_url=self.atlas_guard_url,
                timeout=self.atlas_guard_timeout,
                fail_closed=self.atlas_guard_fail_closed,
                account_id=self.atlas_guard_account_id,
                strategy_id=self.atlas_guard_strategy_id or self.__class__.__name__,
                mode=self.atlas_guard_mode,
                api_token=self.atlas_guard_api_token,
            )
            self._atlas_guard_client_instance = client
        return client

    def atlas_resolve_stop_price(self, pair: str, side: str, rate: float) -> float:
        sl = getattr(self, "stoploss", None)
        if sl is None:
            return 0.0
        sl_ratio = abs(float(sl))
        is_short = str(side or "").strip().lower() in ("short", "sell")
        return rate * (1.0 + sl_ratio) if is_short else rate * (1.0 - sl_ratio)

    def _atlas_resolve_equity(self) -> float | None:
        wallets = getattr(self, "wallets", None)
        if wallets is not None and hasattr(wallets, "get_total_stake_amount"):
            try:
                val = float(wallets.get_total_stake_amount())
                if val > 0:
                    return val
            except Exception:
                return None
        return None

    def atlas_resolve_open_positions(self) -> list[dict[str, Any]] | None:
        """Override when calling a standalone server without `--context-file`."""
        return None

    def _atlas_enforce_entry_gate(self, *, pair: str, amount: float, rate: float, side: str) -> bool:
        norm_side = "SHORT" if str(side or "").strip().lower() in ("short", "sell") else "LONG"
        stop_price = self.atlas_resolve_stop_price(pair, norm_side, float(rate))
        notional = abs(float(amount) * float(rate))
        equity = self._atlas_resolve_equity()
        open_positions = self.atlas_resolve_open_positions()
        verdict = self._atlas_client().check(
            symbol=pair,
            venue=self.atlas_guard_venue,
            asset_class=self.atlas_guard_asset_class,
            side=norm_side,
            entry_price=float(rate),
            stop_price=float(stop_price),
            notional=notional,
            equity=equity,
            open_positions=open_positions,
        )
        self.last_atlas_verdict = verdict
        if not verdict.get("allow", False):
            _LOG.warning(
                "ATLAS_GUARD_DENY pair=%s side=%s decision=%s blocked_by=%s",
                pair, norm_side, verdict.get("decision"), verdict.get("blocked_by"),
            )
            return False
        if verdict.get("would_block"):
            _LOG.info(
                "ATLAS_GUARD_SHADOW_WOULD_BLOCK pair=%s side=%s shadow_blocked_by=%s",
                pair, norm_side, verdict.get("shadow_blocked_by"),
            )
        return True

    def confirm_trade_entry(
        self,
        pair: str,
        order_type: str,
        amount: float,
        rate: float,
        time_in_force: str,
        current_time: Any,
        entry_tag: str | None,
        side: str,
        **kwargs: Any,
    ) -> bool:
        return self._atlas_enforce_entry_gate(pair=pair, amount=amount, rate=rate, side=side)


def atlas_guard(
    url: str = "http://127.0.0.1:8899",
    *,
    timeout: float = 1.0,
    fail_closed: bool = True,
    account_id: str = "default",
    strategy_id: str | None = None,
    mode: str | None = None,
    api_token: str | None = None,
    raise_on_deny: bool = False,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator enforcing Atlas Pre-Trade Risk Gate before running any Python order function."""
    def _decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        sig = inspect.signature(fn)
        client = AtlasGuardClient(
            base_url=url,
            timeout=timeout,
            fail_closed=fail_closed,
            account_id=account_id,
            strategy_id=strategy_id or fn.__name__,
            mode=mode,
            api_token=api_token,
        )

        @functools.wraps(fn)
        def _wrapper(*args: Any, **kwargs: Any) -> Any:
            bound = sig.bind_partial(*args, **kwargs)
            bound.apply_defaults()
            params = bound.arguments
            symbol = params.get("symbol") or params.get("pair") or ""
            side = params.get("side") or params.get("direction") or ""
            entry = params.get("entry_price")
            if entry is None:
                entry = params.get("price")
            stop = params.get("stop_price")
            notional = params.get("notional")
            if notional is None:
                notional = params.get("notional_usdt")
            equity = params.get("equity")
            if equity is None:
                equity = params.get("equity_usdt")

            verdict = client.check(
                symbol=str(symbol),
                venue=str(params["venue"]) if params.get("venue") else None,
                asset_class=str(params["asset_class"]) if params.get("asset_class") else None,
                side=str(side),
                entry_price=float(entry) if entry is not None else 0.0,
                stop_price=float(stop) if stop is not None else 0.0,
                notional=float(notional) if notional is not None else None,
                equity=float(equity) if equity is not None else None,
                quantity=float(params["quantity"]) if params.get("quantity") is not None else None,
                contract_multiplier=float(params["contract_multiplier"]) if params.get("contract_multiplier") is not None else None,
                fx_rate=float(params["fx_rate"]) if params.get("fx_rate") is not None else None,
                ccy=str(params["ccy"]) if params.get("ccy") else None,
                mark_price=float(params["mark_price"]) if params.get("mark_price") is not None else None,
                min_notional=float(params["min_notional"]) if params.get("min_notional") is not None else None,
                step_size=float(params["step_size"]) if params.get("step_size") is not None else None,
                client_order_id=str(params["client_order_id"]) if params.get("client_order_id") else None,
                open_positions=params.get("open_positions") if isinstance(params.get("open_positions"), list) else None,
            )
            if not verdict.get("allow", False):
                if raise_on_deny:
                    raise RiskGateDenied(verdict)
                return {"executed": False, "atlas_verdict": verdict}
            return fn(*args, **kwargs)

        _wrapper.atlas_client = client  # type: ignore[attr-defined]
        return _wrapper

    return _decorator
