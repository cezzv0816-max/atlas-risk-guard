#!/usr/bin/env python3
"""Atlas Risk Guard v2.0 — Clean Authenticated Production Pre-Trade Risk Gate Server.

Zero synthetic demo data, zero third-party dependencies.
Supports:
  - `POST /api/v1/pre-trade-check` (atomic evaluation + TTL quota reservation)
  - `GET  /api/v1/reservations`
  - `POST /api/v1/reservations/{id}/confirm` & `/release`
  - `POST /api/v1/account-state/outcome` (update daily PnL, HWM drawdown & loss streak)
  - `GET  /api/v1/pre-trade-check/{history,verify,report}`
  - `GET  /api/v1/entry-pause` (read-only by default; POST disabled unless explicitly opted in with token)
  - `GET/POST /api/v1/preflight-canary`
  - `GET  /health`, `GET /metrics`
"""
from __future__ import annotations

import argparse
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import pathlib
import re
import sys
from typing import Any, Callable
from urllib.parse import parse_qs, unquote, urlsplit

from ._version import __version__
from .audit import verify_audit_chain
from .audit_report import build_audit_report, render_html_report, render_markdown_report
from .config import GateConfig
from .entry_pause import read_entry_pause, write_entry_pause
from .gate import PreTradeRiskGate
from .models import to_finite_float
from .preflight_canary import run_preflight_canary

LOOPBACK_HOSTS = frozenset(("127.0.0.1", "localhost", "::1"))
_RESV_ACTION_RE = re.compile(r"^/api/v1/reservations/([^/]+)/(confirm|release)$")


def is_loopback_host(host: str) -> bool:
    return str(host or "").strip().lower().strip("[]") in LOOPBACK_HOSTS


def parse_host_header(raw_host: str | None) -> str:
    h = str(raw_host or "").strip().lower()
    if not h:
        return ""
    if h.startswith("["):
        end = h.find("]")
        return h[1:end] if end != -1 else h
    return h.split(":", 1)[0]


def is_json_content_type(raw_ct: str | None) -> bool:
    return str(raw_ct or "").split(";", 1)[0].strip().lower() == "application/json"


def check_origin_header(raw_origin: str | None, *, allow_loopback_origin: bool) -> bool:
    if not raw_origin:
        return True
    if not allow_loopback_origin:
        return False
    try:
        hostname = (urlsplit(raw_origin).hostname or "").strip().lower()
    except Exception:
        return False
    return hostname in LOOPBACK_HOSTS


def check_bearer_token(auth_header: str | None, expected_token: str | None) -> bool:
    if not expected_token:
        return True
    raw = str(auth_header or "").strip()
    if not raw.lower().startswith("bearer "):
        return False
    supplied = raw[7:].strip()
    return bool(supplied) and hmac.compare_digest(supplied, expected_token)


def make_json_file_context_provider(context_file: pathlib.Path | str) -> Callable[[], tuple[dict[str, Any], dict[str, Any]]]:
    """Read-only JSON snapshot loader fed by an external broker/news adapter (fails closed on error)."""
    path = pathlib.Path(context_file)

    def _load() -> tuple[dict[str, Any], dict[str, Any]]:
        if not path.is_file():
            raise FileNotFoundError(f"Context snapshot file not found: {path}")
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("Context snapshot root must be a JSON object")
        if "status" in raw or "news" in raw:
            st = raw.get("status")
            nw = raw.get("news")
            if st is not None and not isinstance(st, dict):
                raise ValueError("Context snapshot `status` must be a JSON object")
            if nw is not None and not isinstance(nw, dict):
                raise ValueError("Context snapshot `news` must be a JSON object")
            return (st or {}), (nw or {})
        return raw, raw

    return _load


class ProductionGateHandler(BaseHTTPRequestHandler):
    gate: PreTradeRiskGate
    api_token: str | None = None
    operator_token: str | None = None
    allow_non_loopback: bool = False
    allow_http_entry_pause: bool = False
    standalone_rules_only: bool = False
    context_source_label: str = "none"

    def log_message(self, fmt: str, *args: Any) -> None:
        pass

    def _send_json(self, obj: Any, code: int = 200) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_text(self, text: str, ctype: str = "text/plain; charset=utf-8", code: int = 200) -> None:
        body = text.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _enforce_security_boundary(self, *, require_auth: bool, is_post: bool) -> bool:
        if not self.allow_non_loopback:
            req_host = parse_host_header(self.headers.get("Host"))
            if req_host and not is_loopback_host(req_host):
                self._send_json({"ok": False, "error": "INVALID_HOST_HEADER"}, code=403)
                return False
        raw_origin = self.headers.get("Origin")
        if raw_origin:
            if is_post or not check_origin_header(raw_origin, allow_loopback_origin=True):
                self._send_json({"ok": False, "error": "CROSS_ORIGIN_FORBIDDEN"}, code=403)
                return False
        if require_auth:
            auth_hdr = self.headers.get("Authorization")
            ok_trader = check_bearer_token(auth_hdr, self.api_token)
            ok_op = bool(self.operator_token) and check_bearer_token(auth_hdr, self.operator_token)
            if not (ok_trader or ok_op):
                self._send_json({"ok": False, "error": "UNAUTHORIZED_BEARER_TOKEN_REQUIRED"}, code=401)
                return False
        return True

    def _enforce_operator_boundary(self) -> bool:
        """Privileged OMS/operator role check: NEVER accepts the trader `ATLAS_API_TOKEN`."""
        if not self._enforce_security_boundary(require_auth=False, is_post=True):
            return False
        if not self.operator_token:
            self._send_json({
                "ok": False,
                "error": "OPERATOR_TOKEN_NOT_CONFIGURED_FAIL_CLOSED",
                "hint": "Set distinct ATLAS_OPERATOR_TOKEN for privileged OMS/operator endpoints or use local CLIs.",
            }, code=403)
            return False
        auth_hdr = self.headers.get("Authorization")
        if not str(auth_hdr or "").strip().lower().startswith("bearer "):
            self._send_json({"ok": False, "error": "UNAUTHORIZED_OPERATOR_TOKEN_REQUIRED"}, code=401)
            return False
        if not check_bearer_token(auth_hdr, self.operator_token):
            self._send_json({"ok": False, "error": "FORBIDDEN_OPERATOR_ROLE_REQUIRED"}, code=403)
            return False
        return True

    def _read_json_body(self, *, allow_empty: bool = False) -> tuple[dict[str, Any] | None, bool]:
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            self._send_json({"ok": False, "error": "INVALID_CONTENT_LENGTH"}, code=400)
            return None, False
        if allow_empty and length == 0:
            return {}, True
        if not is_json_content_type(self.headers.get("Content-Type")):
            self._send_json({"ok": False, "error": "UNSUPPORTED_MEDIA_TYPE_JSON_REQUIRED"}, code=415)
            return None, False
        if length <= 0 or length > 65536:
            self._send_json({"ok": False, "error": "PAYLOAD_SIZE_OUT_OF_RANGE"}, code=400)
            return None, False
        try:
            raw_bytes = self.rfile.read(length)
            payload = json.loads(raw_bytes.decode("utf-8"))
        except Exception as exc:
            self._send_json({"ok": False, "error": f"INVALID_JSON: {exc}"}, code=400)
            return None, False
        if not isinstance(payload, dict):
            self._send_json({"ok": False, "error": "JSON_OBJECT_REQUIRED"}, code=400)
            return None, False
        return payload, True

    def do_GET(self) -> None:
        sp = urlsplit(self.path)
        path = sp.path
        qs = parse_qs(sp.query)

        if path in ("/health", "/status", "/api/health"):
            if not self._enforce_security_boundary(require_auth=False, is_post=False):
                return
            snap = self.gate.health_snapshot()
            authed = check_bearer_token(self.headers.get("Authorization"), self.api_token)
            if self.api_token and not authed:
                return self._send_json({
                    "ok": snap.get("ok"),
                    "status": snap.get("status"),
                    "version": snap.get("version"),
                    "deployment_role": "production_gate",
                    "auth_required": True,
                }, code=200 if snap.get("ok") else 503)
            snap["deployment_role"] = "production_gate"
            snap["standalone_rules_only"] = self.standalone_rules_only
            snap["context_source"] = self.context_source_label
            snap["auth_required"] = bool(self.api_token)
            snap["http_entry_pause_enabled"] = self.allow_http_entry_pause
            return self._send_json(snap, code=200 if snap.get("ok") else 503)

        if not self._enforce_security_boundary(require_auth=True, is_post=False):
            return

        if path == "/metrics":
            return self._send_text(
                self.gate.prometheus_metrics(), ctype="text/plain; version=0.0.4; charset=utf-8", code=200
            )
        if path == "/api/v1/reservations":
            acct = (qs.get("account_id") or qs.get("tenant_id") or [None])[0]
            rows = self.gate.active_reservations(account_id=acct)
            return self._send_json({"schema": "atlas_inflight_reservations_v2", "count": len(rows), "reservations": rows})
        if path == "/api/v1/pre-trade-check/history":
            try:
                lim = int((qs.get("limit") or ["50"])[0])
            except ValueError:
                lim = 50
            acct = (qs.get("account_id") or qs.get("tenant_id") or [None])[0]
            strat = (qs.get("strategy_id") or [None])[0]
            rows = self.gate.history(lim, account_id=acct, strategy_id=strat)
            return self._send_json({"schema": "atlas_pre_trade_history_v2", "count": len(rows), "rows": rows})
        if path == "/api/v1/pre-trade-check/verify":
            res = verify_audit_chain(self.gate.audit_path, hmac_key=self.gate._hmac_key)
            return self._send_json(res, code=200 if res.get("ok") else 409)
        if path == "/api/v1/pre-trade-check/report":
            acct = (qs.get("account_id") or qs.get("tenant_id") or [None])[0]
            strat = (qs.get("strategy_id") or [None])[0]
            fmt = ((qs.get("format") or ["json"])[0] or "json").strip().lower()
            rep = build_audit_report(
                self.gate.audit_path, account_id=acct, strategy_id=strat, hmac_key=self.gate._hmac_key
            )
            code = 200 if rep["chain"].get("ok") else 409
            if fmt == "md":
                return self._send_text(render_markdown_report(rep), ctype="text/markdown; charset=utf-8", code=code)
            if fmt == "html":
                return self._send_text(render_html_report(rep), ctype="text/html; charset=utf-8", code=code)
            return self._send_json(rep, code=code)
        if path == "/api/v1/entry-pause":
            st = read_entry_pause(path=self.gate.entry_pause_path, data_dir=self.gate.data_dir)
            return self._send_json(st, code=200 if st.get("status") != "INVALID_FAIL_CLOSED" else 503)
        if path == "/api/v1/preflight-canary":
            refresh = ((qs.get("refresh") or ["0"])[0] or "0").strip().lower() in ("1", "true", "yes")
            rep = self.gate.cached_canary_status()
            if refresh or rep is None:
                rep = run_preflight_canary(self.gate, output_path=self.gate.canary_path)
                self.gate.set_canary_status(rep)
            return self._send_json(rep, code=200 if rep.get("status") == "PASS" else 503)
        return self._send_json({"ok": False, "error": "NOT_FOUND"}, code=404)

    def do_POST(self) -> None:
        sp = urlsplit(self.path)
        path = sp.path

        resv_match = _RESV_ACTION_RE.match(path)
        if resv_match:
            if not self._enforce_operator_boundary():
                return
            resv_id = unquote(resv_match.group(1))
            action = resv_match.group(2)
            payload, ok = self._read_json_body(allow_empty=True)
            if not ok or payload is None:
                return
            acct = payload.get("account_id")
            released = (
                self.gate.confirm_reservation(resv_id, account_id=str(acct) if acct else None)
                if action == "confirm"
                else self.gate.release_reservation(resv_id, account_id=str(acct) if acct else None)
            )
            if released is None:
                return self._send_json({"ok": False, "error": "RESERVATION_NOT_FOUND", "id": resv_id}, code=404)
            return self._send_json({"ok": True, "action": action, "reservation": released}, code=200)

        if path == "/api/v1/account-state/outcome":
            if not self._enforce_operator_boundary():
                return
            payload, ok = self._read_json_body()
            if not ok or payload is None:
                return
            pnl = to_finite_float(payload.get("pnl_pct"))
            eq = to_finite_float(payload.get("equity"))
            if pnl is None:
                return self._send_json({"ok": False, "error": "FINITE_PNL_PCT_REQUIRED"}, code=400)
            if payload.get("equity") is not None and (eq is None or eq <= 0):
                return self._send_json({"ok": False, "error": "POSITIVE_EQUITY_REQUIRED"}, code=400)
            acct_id = str(payload.get("account_id") or "default")
            state = self.gate.record_trade_outcome(acct_id, pnl_pct=pnl, equity=eq)
            return self._send_json({"ok": True, "account_id": acct_id, "account_state": state}, code=200)

        if path == "/api/v1/account-state/reset":
            if not self._enforce_operator_boundary():
                return
            payload, ok = self._read_json_body()
            if not ok or payload is None:
                return
            reason = str(payload.get("reason") or "").strip()
            if not reason:
                return self._send_json({"ok": False, "error": "RESET_REASON_REQUIRED"}, code=400)
            hwm = to_finite_float(payload.get("reset_hwm_to_equity"))
            if payload.get("reset_hwm_to_equity") is not None and (hwm is None or hwm <= 0):
                return self._send_json({"ok": False, "error": "POSITIVE_RESET_HWM_REQUIRED"}, code=400)
            acct_id = str(payload.get("account_id") or "default")
            res = self.gate.reset_account_circuit_breakers(
                acct_id,
                reset_hwm_to_equity=hwm,
                clear_daily_halt=bool(payload.get("clear_daily_halt", True)),
                clear_drawdown_halt=bool(payload.get("clear_drawdown_halt", True)),
                clear_cooldown=bool(payload.get("clear_cooldown", True)),
                operator=str(payload.get("operator") or "http-operator"),
                reason=reason,
            )
            return self._send_json(res, code=200)

        if path == "/api/v1/entry-pause":
            if not self.allow_http_entry_pause:
                if not self._enforce_security_boundary(require_auth=True, is_post=True):
                    return
                return self._send_json({
                    "ok": False,
                    "error": "ENTRY_PAUSE_HTTP_MUTATION_DISABLED",
                    "hint": "Use atomic local CLI `atlas-entry-pause on/off`.",
                }, code=403)
            if not self._enforce_operator_boundary():
                return
            payload, ok = self._read_json_body()
            if not ok or payload is None:
                return
            try:
                hrs = payload.get("hours")
                hrs_val = float(hrs) if (hrs is not None and str(hrs).strip() != "") else None
                st = write_entry_pause(
                    paused=bool(payload.get("paused")),
                    reason=payload.get("reason"),
                    until=payload.get("until"),
                    hours=hrs_val,
                    path=self.gate.entry_pause_path,
                    data_dir=self.gate.data_dir,
                    operator=str(payload.get("operator") or "http-operator"),
                )
                return self._send_json(st, code=200)
            except ValueError as exc:
                return self._send_json({"ok": False, "error": str(exc)}, code=400)

        if not self._enforce_security_boundary(require_auth=True, is_post=True):
            return

        if path == "/api/v1/preflight-canary":
            _, ok = self._read_json_body(allow_empty=True)
            if not ok:
                return
            rep = run_preflight_canary(self.gate, output_path=self.gate.canary_path)
            self.gate.set_canary_status(rep)
            return self._send_json(rep, code=200 if rep.get("status") == "PASS" else 503)

        if path == "/api/v1/pre-trade-check":
            payload, ok = self._read_json_body()
            if not ok or payload is None:
                return
            verdict = self.gate.evaluate(payload)
            return self._send_json(verdict, code=503 if verdict.get("outcome_type") == "SYSTEM_ERROR" else 200)

        return self._send_json({"ok": False, "error": "NOT_FOUND"}, code=404)


def create_production_server(
    host: str | None = None,
    port: int | None = None,
    *,
    data_dir: pathlib.Path | str | None = None,
    config: GateConfig | None = None,
    config_path: pathlib.Path | str | None = None,
    context_provider: Callable[[], tuple[dict[str, Any], dict[str, Any]]] | None = None,
    context_file: pathlib.Path | str | None = None,
    standalone_rules_only: bool | None = None,
    api_token: str | None = None,
    operator_token: str | None = None,
    hmac_key: str | bytes | None = None,
    allow_non_loopback: bool | None = None,
    allow_http_entry_pause: bool | None = None,
) -> ThreadingHTTPServer:
    eff_host = host if host is not None else os.environ.get("ATLAS_HOST", "127.0.0.1")
    eff_port = port if port is not None else int(os.environ.get("ATLAS_PORT", "8899"))
    eff_data = pathlib.Path(data_dir or os.environ.get("ATLAS_DATA_DIR") or "data")
    eff_cfg_path = config_path or os.environ.get("ATLAS_CONFIG_PATH") or None
    eff_ctx_file = context_file or os.environ.get("ATLAS_CONTEXT_FILE") or None
    eff_token_raw = api_token if api_token is not None else os.environ.get("ATLAS_API_TOKEN")
    eff_token = eff_token_raw.strip() if isinstance(eff_token_raw, str) and eff_token_raw.strip() else None
    eff_op_raw = operator_token if operator_token is not None else os.environ.get("ATLAS_OPERATOR_TOKEN")
    eff_op_token = eff_op_raw.strip() if isinstance(eff_op_raw, str) and eff_op_raw.strip() else None

    eff_allow_non_lb = (
        bool(allow_non_loopback)
        if allow_non_loopback is not None
        else os.environ.get("ATLAS_ALLOW_NON_LOOPBACK", "").strip().lower() in ("1", "true", "yes")
    )
    eff_allow_http_ep = (
        bool(allow_http_entry_pause)
        if allow_http_entry_pause is not None
        else os.environ.get("ATLAS_ALLOW_HTTP_ENTRY_PAUSE", "").strip().lower() in ("1", "true", "yes")
    )
    eff_standalone = (
        bool(standalone_rules_only)
        if standalone_rules_only is not None
        else os.environ.get("ATLAS_STANDALONE_RULES_ONLY", "").strip().lower() in ("1", "true", "yes")
    )

    if eff_token and eff_op_token and hmac.compare_digest(eff_token, eff_op_token):
        raise RuntimeError(
            "ATLAS_OPERATOR_TOKEN must be distinct from ATLAS_API_TOKEN (Fail-Closed role separation)."
        )
    if not is_loopback_host(eff_host) and (not eff_allow_non_lb or not eff_token):
        raise RuntimeError(
            f"Refusing to bind non-loopback host {eff_host!r} without BOTH "
            "ATLAS_ALLOW_NON_LOOPBACK=1 and ATLAS_API_TOKEN set (Fail-Closed)."
        )
    if eff_allow_http_ep and not eff_op_token:
        raise RuntimeError(
            "Refusing to enable HTTP POST /api/v1/entry-pause without distinct ATLAS_OPERATOR_TOKEN set."
        )

    eff_provider = context_provider
    ctx_label = "custom_callable" if eff_provider is not None else "none"
    if eff_provider is None and eff_ctx_file:
        eff_provider = make_json_file_context_provider(eff_ctx_file)
        ctx_label = f"file:{pathlib.Path(eff_ctx_file).name}"

    eff_cfg = config
    if eff_cfg is None and eff_cfg_path is None:
        env_mode = os.environ.get("ATLAS_GATE_MODE", "enforce").strip().lower()
        mode_val = env_mode if env_mode in ("enforce", "shadow") else "enforce"
        eff_cfg = GateConfig.standalone_rules_only(mode=mode_val) if eff_standalone else GateConfig(mode=mode_val)
        if eff_standalone:
            ctx_label = "standalone_rules_only"

    gate = PreTradeRiskGate(
        data_dir=eff_data,
        config=eff_cfg,
        config_path=eff_cfg_path,
        context_provider=eff_provider,
        hmac_key=hmac_key,
    )

    class _BoundProdHandler(ProductionGateHandler):
        pass

    _BoundProdHandler.gate = gate
    _BoundProdHandler.api_token = eff_token
    _BoundProdHandler.operator_token = eff_op_token
    _BoundProdHandler.allow_non_loopback = eff_allow_non_lb
    _BoundProdHandler.allow_http_entry_pause = eff_allow_http_ep
    _BoundProdHandler.standalone_rules_only = eff_standalone
    _BoundProdHandler.context_source_label = ctx_label

    srv = ThreadingHTTPServer((eff_host, eff_port), _BoundProdHandler)
    srv.gate = gate  # type: ignore[attr-defined]
    return srv


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Atlas Risk Guard v2.0 — Authenticated Production Pre-Trade Risk Gate Server.")
    parser.add_argument("--host", default=None)
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--data-dir", default=None)
    parser.add_argument("--config", default=None)
    parser.add_argument("--context-file", default=None)
    parser.add_argument("--standalone-rules-only", action="store_true")
    args = parser.parse_args(argv)

    try:
        srv = create_production_server(
            host=args.host, port=args.port, data_dir=args.data_dir,
            config_path=args.config, context_file=args.context_file,
            standalone_rules_only=True if args.standalone_rules_only else None,
        )
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    addr, bound_port = srv.server_address[:2]
    cfg = srv.gate.active_config()
    print(
        f"Atlas Risk Guard v{__version__} listening on http://{addr}:{bound_port}/ "
        f"(mode={cfg.mode}, context={srv.RequestHandlerClass.context_source_label}, "
        f"auth={'bearer' if srv.RequestHandlerClass.api_token else 'loopback-only'})"
    )
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
