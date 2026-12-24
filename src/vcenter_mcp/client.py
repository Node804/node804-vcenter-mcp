"""vCenter session manager: one SOAP (pyVmomi) + one REST session per target.

Why this exists (the research report's "session expiry" finding): vCenter API
sessions idle out after ~30 minutes and pyVmomi then raises
``vim.fault.NotAuthenticated``. A long-lived stdio MCP server that never
re-logs-in "works yesterday, fails today". Every call therefore goes through
:meth:`VCenterClient.soap` / :meth:`VCenterClient.rest_get`, which:

* connect lazily on first use,
* probe ``sessionManager.currentSession`` after a long idle (it returns None,
  rather than raising, once the session has expired),
* re-login once on ``NotAuthenticated`` / HTTP 401 and retry the call,
* rebuild the connection once on transport errors (reset, TLS, timeout),
* back off on HTTP 503 (the vAPI endpoint sheds load with 503s).

Errors surface as :class:`VCenterError` with secrets redacted — tools turn them
into ``{"error": ...}`` so a failure never reads as an empty inventory.
"""

from __future__ import annotations

import contextlib
import http.client
import os
import ssl
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx
from node804_mcp_toolkit import TlsConfig
from pyVim.connect import Disconnect, SmartConnect
from pyVmomi import vim

from ._redact import redact_exception
from .config.targets import VCenterTarget, is_multi_target, resolve_target

IDLE_PROBE_SECONDS = 20 * 60
"""Probe the SOAP session after this much idle time (vCenter default timeout: 30 min)."""

_TRANSPORT_ERRORS: tuple[type[BaseException], ...] = (OSError, http.client.HTTPException)
"""ConnectionError, ssl.SSLError, TimeoutError are all OSError subclasses."""


class VCenterError(Exception):
    """A redacted, model-safe error from talking to vCenter."""

    def __init__(self, message: str, *, kind: str = "error", status: int | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.kind = kind
        self.status = status


@dataclass(frozen=True)
class ResolveError:
    message: str


def _api_timeout() -> float:
    try:
        return max(5.0, float(os.environ.get("VCENTER_API_TIMEOUT", "60")))
    except ValueError:
        return 60.0


def build_ssl_context(tls: TlsConfig) -> ssl.SSLContext:
    """SSL context shared by pyVmomi and httpx. Verify-by-default.

    For an internal VMCA, download the root from ``https://<vcenter>/certs/download.zip``
    and point ``VCENTER_TLS_CA`` at it instead of disabling verification.
    """
    ctx = ssl.create_default_context()
    if not tls.verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    if tls.ca_bundle:
        ctx.load_verify_locations(cadata=tls.ca_bundle.decode("ascii", "ignore"))
    return ctx


def _friendly(exc: BaseException) -> VCenterError:
    """Map common connection failures to actionable messages."""
    if isinstance(exc, vim.fault.InvalidLogin):
        return VCenterError("vCenter rejected the credentials (InvalidLogin).", kind="auth")
    if isinstance(exc, ssl.SSLCertVerificationError):
        return VCenterError(
            "TLS certificate verification failed. Trust the vCenter VMCA root via "
            "VCENTER_TLS_CA (from https://<vcenter>/certs/download.zip) rather than "
            f"disabling verification. Detail: {redact_exception(exc)}",
            kind="tls",
        )
    if isinstance(exc, vim.fault.NoPermission):
        return VCenterError(
            f"vCenter denied the request (NoPermission): {redact_exception(exc)}. "
            "Check the service account's role and that it is assigned at the root with propagate.",
            kind="permission",
        )
    if isinstance(exc, _TRANSPORT_ERRORS):
        return VCenterError(f"Could not reach vCenter: {redact_exception(exc)}", kind="transport")
    return VCenterError(redact_exception(exc))


class VCenterClient:
    """Thread-safe session holder for one vCenter target."""

    def __init__(
        self,
        target: VCenterTarget,
        tls: TlsConfig,
        *,
        connect: Callable[..., Any] = SmartConnect,
        http_transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.target = target
        self._tls = tls
        self._connect = connect
        self._http_transport = http_transport
        self._lock = threading.RLock()
        self._si: Any = None
        self._last_ok = 0.0
        self._connected_at: float | None = None
        self._relogins = 0
        self._http: httpx.Client | None = None
        self._rest_token: str | None = None

    # --- SOAP -----------------------------------------------------------------

    def _login_soap(self) -> Any:
        try:
            si = self._connect(
                host=self.target.host,
                port=self.target.port,
                user=self.target.username,
                pwd=self.target.password,
                sslContext=build_ssl_context(self._tls),
                httpConnectionTimeout=_api_timeout(),
            )
        except Exception as exc:
            raise _friendly(exc) from None
        if si is None:
            raise VCenterError("SmartConnect returned no service instance.", kind="auth")
        self._si = si
        self._connected_at = time.monotonic()
        self._last_ok = self._connected_at
        return si

    def _ensure_soap(self) -> Any:
        with self._lock:
            if self._si is None:
                return self._login_soap()
            if time.monotonic() - self._last_ok > IDLE_PROBE_SECONDS:
                try:
                    alive = self._si.content.sessionManager.currentSession is not None
                except Exception:
                    alive = False
                if not alive:
                    self._relogins += 1
                    return self._login_soap()
            return self._si

    def soap[T](self, fn: Callable[[Any], T]) -> T:
        """Run ``fn(service_instance)`` with one re-login / reconnect retry."""
        si = self._ensure_soap()
        try:
            result = fn(si)
        except vim.fault.NotAuthenticated:
            with self._lock:
                self._relogins += 1
                si = self._login_soap()
            result = self._run_once(fn, si)
        except _TRANSPORT_ERRORS:
            with self._lock:
                self._relogins += 1
                si = self._login_soap()
            result = self._run_once(fn, si)
        except VCenterError:
            raise
        except Exception as exc:
            raise _friendly(exc) from None
        self._last_ok = time.monotonic()
        return result

    def _run_once[T](self, fn: Callable[[Any], T], si: Any) -> T:
        try:
            result = fn(si)
        except Exception as exc:
            raise _friendly(exc) from None
        self._last_ok = time.monotonic()
        return result

    # --- REST -----------------------------------------------------------------

    def _http_client(self) -> httpx.Client:
        if self._http is None or self._http.is_closed:
            kwargs: dict[str, Any] = {
                "base_url": f"https://{self.target.host}:{self.target.port}",
                "timeout": _api_timeout(),
            }
            if self._http_transport is not None:
                kwargs["transport"] = self._http_transport
            else:
                kwargs["verify"] = build_ssl_context(self._tls)
            self._http = httpx.Client(**kwargs)
        return self._http

    def _login_rest(self) -> str:
        http = self._http_client()
        try:
            resp = http.post("/api/session", auth=(self.target.username, self.target.password))
        except httpx.HTTPError as exc:
            raise _friendly(exc.__context__ or exc) from None
        if resp.status_code in (401, 403):
            raise VCenterError(
                "vCenter REST login rejected the credentials.", kind="auth", status=resp.status_code
            )
        if resp.status_code >= 400:
            raise VCenterError(
                f"vCenter REST login failed with HTTP {resp.status_code}.", status=resp.status_code
            )
        token = resp.json()
        if not isinstance(token, str) or not token:
            raise VCenterError("vCenter REST login returned no session token.")
        self._rest_token = token
        return token

    def rest_get(self, path: str) -> Any:
        """GET a vCenter REST path (``/api/...``) and return parsed JSON.

        Raises :class:`VCenterError` with ``status`` set (404 for an endpoint
        this vCenter version does not have).
        """
        with self._lock:
            token = self._rest_token or self._login_rest()
        http = self._http_client()
        delays = (0.5, 1.5)
        relogged = False
        attempt = 0
        while True:
            try:
                resp = http.get(path, headers={"vmware-api-session-id": token})
            except httpx.HTTPError as exc:
                raise _friendly(exc.__context__ or exc) from None
            if resp.status_code == 401 and not relogged:
                relogged = True
                with self._lock:
                    self._relogins += 1
                    token = self._login_rest()
                continue
            if resp.status_code == 503 and attempt < len(delays):
                time.sleep(delays[attempt])
                attempt += 1
                continue
            if resp.status_code >= 400:
                detail = ""
                try:
                    body = resp.json()
                    msgs = body.get("messages") if isinstance(body, dict) else None
                    if msgs:
                        detail = "; ".join(
                            str(m.get("default_message", "")) for m in msgs if isinstance(m, dict)
                        )
                    elif isinstance(body, dict) and body.get("error_type"):
                        detail = str(body.get("error_type"))
                except ValueError:
                    pass
                raise VCenterError(
                    f"GET {path} failed with HTTP {resp.status_code}{': ' + detail if detail else ''}",
                    kind="not_found" if resp.status_code == 404 else "http",
                    status=resp.status_code,
                )
            if not resp.content:
                return None
            return resp.json()

    # --- Meta -----------------------------------------------------------------

    def status(self) -> dict[str, Any]:
        now = time.monotonic()
        return {
            "soap_connected": self._si is not None,
            "soap_session_age_s": round(now - self._connected_at) if self._connected_at else None,
            "soap_idle_s": round(now - self._last_ok) if self._si is not None else None,
            "rest_session": self._rest_token is not None,
            "relogins": self._relogins,
        }

    def close(self) -> None:
        with self._lock:
            if self._si is not None:
                with contextlib.suppress(Exception):
                    Disconnect(self._si)
                self._si = None
            if self._http is not None and not self._http.is_closed:
                if self._rest_token:
                    with contextlib.suppress(httpx.HTTPError):
                        self._http.delete(
                            "/api/session", headers={"vmware-api-session-id": self._rest_token}
                        )
                self._http.close()
            self._rest_token = None


_CLIENTS: dict[str, VCenterClient] = {}
_CLIENTS_LOCK = threading.Lock()


def get_client(name: str | None, *, tls: TlsConfig) -> VCenterClient | ResolveError:
    """Return a cached (lazily connected) client for the named target."""
    target = resolve_target(name)
    if target is None:
        if name is None and is_multi_target():
            return ResolveError(
                "Multiple vCenters are configured — specify one with the 'vcenter' "
                "parameter (see list_vcenters)."
            )
        if name is None:
            return ResolveError(
                "No vCenter configured. Run node804-vcenter-setup (see README) or set "
                "VCENTER_HOST / VCENTER_USERNAME / VCENTER_PASSWORD."
            )
        return ResolveError(f"vCenter '{name}' not found. Use list_vcenters to see targets.")
    with _CLIENTS_LOCK:
        client = _CLIENTS.get(target.name)
        if client is None or client.target != target:
            client = VCenterClient(target, tls)
            _CLIENTS[target.name] = client
        return client


def cached_clients() -> dict[str, VCenterClient]:
    return dict(_CLIENTS)


def reset_client_cache() -> None:
    with _CLIENTS_LOCK:
        for client in _CLIENTS.values():
            client.close()
        _CLIENTS.clear()


__all__ = [
    "ResolveError",
    "VCenterClient",
    "VCenterError",
    "build_ssl_context",
    "cached_clients",
    "get_client",
    "reset_client_cache",
]
