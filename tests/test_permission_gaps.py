"""Permission gaps must surface as unknown, never as "healthy" or "nothing there"."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from pyVmomi import vim

from vcenter_mcp import server
from vcenter_mcp.client import VCenterError
from vcenter_mcp.tools import _common
from vcenter_mcp.tools import health as health_tools
from vcenter_mcp.vsphere.collect import Retrieved

from .conftest import fake_si, obj_content

HOST_CERT = {"kind": "esxi_host", "host": "esx1", "subject": None, "days_left": 3.0}


class DeniedRestClient:
    """SOAP callables run directly; every REST path is refused."""

    target = SimpleNamespace(name="t")

    def __init__(self, si: Any = None) -> None:
        self.si = si

    def soap(self, fn: Any) -> Any:
        return fn(self.si)

    def rest_get(self, path: str) -> Any:
        raise VCenterError(f"GET {path} failed with HTTP 403", kind="http", status=403)


def _raises(kind: str) -> Any:
    def fn(si: Any) -> Any:
        raise VCenterError(f"refused ({kind})", kind=kind)

    return fn


async def _call(name: str, **kwargs: Any) -> Any:
    _content, structured = await server.mcp.call_tool(name, kwargs)
    return structured.get("result", structured)


def _use(monkeypatch: pytest.MonkeyPatch, client: Any) -> None:
    monkeypatch.setattr(_common, "get_client", lambda name, *, tls: client)


async def test_expirations_keep_certificates_when_licenses_denied(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _use(monkeypatch, DeniedRestClient())
    monkeypatch.setattr(health_tools, "host_certificates", lambda si: ([HOST_CERT], []))
    monkeypatch.setattr(health_tools, "licenses", _raises("permission"))
    out = await _call("get_expirations")
    assert "error" not in out
    assert out["certificates"] == [HOST_CERT]
    assert {"item": "licenses", "reason": "refused (permission)"} in out["unavailable"]


async def test_expirations_keep_licenses_when_host_certificates_denied(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _use(monkeypatch, DeniedRestClient())
    monkeypatch.setattr(health_tools, "host_certificates", _raises("permission"))
    monkeypatch.setattr(health_tools, "licenses", lambda si: [{"name": "ent", "days_left": 5}])
    out = await _call("get_expirations")
    assert out["licenses"] == [{"name": "ent", "days_left": 5}]
    assert "host_certificates" in {u["item"] for u in out["unavailable"]}


async def test_expirations_unreachable_vcenter_is_still_an_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _use(monkeypatch, DeniedRestClient())
    monkeypatch.setattr(health_tools, "host_certificates", _raises("transport"))
    out = await _call("get_expirations")
    assert out["error_kind"] == "transport"


async def test_summary_with_unavailable_items_is_incomplete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _use(monkeypatch, DeniedRestClient())
    gap = {"problems": [], "unavailable": [{"item": "health/storage", "reason": "HTTP 403"}]}
    monkeypatch.setattr(
        health_tools, "_check_functions", lambda client, ev: {"appliance": lambda: gap}
    )
    out = await _call("get_health_summary")
    assert out["status"] == "incomplete"
    assert out["unavailable"][0]["item"] == "health/storage"


def test_hosts_check_flags_an_inventory_with_no_visible_hosts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(health_tools, "collect_hosts", lambda si: ([], Retrieved()))
    checks = health_tools._check_functions(DeniedRestClient(), False)  # type: ignore[arg-type]
    assert [u["item"] for u in checks["hosts"]()["unavailable"]] == ["hosts"]


@pytest.mark.parametrize("root_returned", [True, False])
async def test_withheld_alarms_are_partial_not_empty(
    monkeypatch: pytest.MonkeyPatch, root_returned: bool
) -> None:
    root = vim.Folder("group-d1")
    denied = obj_content(root, {}, [("triggeredAlarmState", vim.fault.NoPermission())])
    si, _pc, _view = fake_si([[denied]] if root_returned else [])
    si.content.rootFolder = root
    client = DeniedRestClient(si)
    _use(monkeypatch, client)
    assert (await _call("get_alarms"))["partial"] is True
    checks = health_tools._check_functions(client, False)  # type: ignore[arg-type]
    assert checks["alarms"]()["partial"]["partial"] is True


async def test_no_triggered_alarms_is_not_partial(monkeypatch: pytest.MonkeyPatch) -> None:
    root = vim.Folder("group-d1")
    si, _pc, _view = fake_si([[obj_content(root, {"triggeredAlarmState": []})]])
    si.content.rootFolder = root
    _use(monkeypatch, DeniedRestClient(si))
    out = await _call("get_alarms")
    assert out["count"] == 0 and "partial" not in out
