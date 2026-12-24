"""Session manager: re-login on NotAuthenticated, reconnect on transport errors,
REST 401 re-login, 503 backoff, 404 surfaced as not_found."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import httpx
import pytest
import respx
from node804_mcp_toolkit import TlsConfig
from pyVmomi import vim

from vcenter_mcp import client as client_mod
from vcenter_mcp.client import VCenterClient, VCenterError
from vcenter_mcp.config.targets import VCenterTarget

TARGET = VCenterTarget(name="t", host="vc.test", username="u", password="p")
TLS = TlsConfig(verify=False)


def _connect_factory() -> tuple[Any, list[int]]:
    logins: list[int] = []

    def connect(**kwargs: Any) -> Any:
        logins.append(1)
        assert kwargs["host"] == "vc.test" and kwargs["user"] == "u"
        return SimpleNamespace(id=len(logins))

    return connect, logins


def test_soap_relogin_on_not_authenticated() -> None:
    connect, logins = _connect_factory()
    c = VCenterClient(TARGET, TLS, connect=connect)
    calls: list[int] = []

    def fn(si: Any) -> int:
        calls.append(si.id)
        if si.id == 1:
            raise vim.fault.NotAuthenticated()
        return 42

    assert c.soap(fn) == 42
    assert calls == [1, 2] and len(logins) == 2
    assert c.status()["relogins"] == 1


def test_soap_reconnect_on_transport_error() -> None:
    connect, logins = _connect_factory()
    c = VCenterClient(TARGET, TLS, connect=connect)
    state = {"n": 0}

    def fn(si: Any) -> str:
        state["n"] += 1
        if state["n"] == 1:
            raise ConnectionResetError("reset by peer")
        return "ok"

    assert c.soap(fn) == "ok" and len(logins) == 2


def test_soap_second_failure_surfaces_as_error() -> None:
    connect, _ = _connect_factory()
    c = VCenterClient(TARGET, TLS, connect=connect)

    def fn(si: Any) -> None:
        raise vim.fault.NotAuthenticated()

    with pytest.raises(VCenterError):
        c.soap(fn)


def test_invalid_login_is_friendly() -> None:
    def connect(**kwargs: Any) -> Any:
        raise vim.fault.InvalidLogin()

    c = VCenterClient(TARGET, TLS, connect=connect)
    with pytest.raises(VCenterError) as exc:
        c.soap(lambda si: None)
    assert exc.value.kind == "auth"


def test_idle_probe_relogs_when_session_gone(monkeypatch: pytest.MonkeyPatch) -> None:
    connect, logins = _connect_factory()
    c = VCenterClient(TARGET, TLS, connect=connect)
    c.soap(lambda si: None)
    c._si.content = SimpleNamespace(sessionManager=SimpleNamespace(currentSession=None))
    c._last_ok -= client_mod.IDLE_PROBE_SECONDS + 1
    c.soap(lambda si: None)
    assert len(logins) == 2


BASE = "https://vc.test:443"


@respx.mock
def test_rest_relogin_on_401_and_backoff_on_503(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_mod.time, "sleep", lambda s: None)
    login = respx.post(f"{BASE}/api/session").mock(
        side_effect=[httpx.Response(201, json="tok1"), httpx.Response(201, json="tok2")]
    )
    route = respx.get(f"{BASE}/api/appliance/health/system").mock(
        side_effect=[
            httpx.Response(401),
            httpx.Response(503),
            httpx.Response(200, json="green"),
        ]
    )
    c = VCenterClient(TARGET, TLS)
    assert c.rest_get("/api/appliance/health/system") == "green"
    assert login.call_count == 2
    assert route.calls[-1].request.headers["vmware-api-session-id"] == "tok2"


@respx.mock
def test_rest_404_is_not_found() -> None:
    respx.post(f"{BASE}/api/session").mock(return_value=httpx.Response(201, json="tok"))
    respx.get(f"{BASE}/api/nope").mock(
        return_value=httpx.Response(404, json={"error_type": "NOT_FOUND", "messages": []})
    )
    c = VCenterClient(TARGET, TLS)
    with pytest.raises(VCenterError) as exc:
        c.rest_get("/api/nope")
    assert exc.value.kind == "not_found" and exc.value.status == 404


@respx.mock
def test_rest_login_rejected() -> None:
    respx.post(f"{BASE}/api/session").mock(return_value=httpx.Response(401))
    c = VCenterClient(TARGET, TLS)
    with pytest.raises(VCenterError) as exc:
        c.rest_get("/api/appliance/health/system")
    assert exc.value.kind == "auth"
