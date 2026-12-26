"""audit_permissions: risky grants and roles, and what cannot be seen."""

from __future__ import annotations

from types import SimpleNamespace as NS
from typing import Any

import pytest
from pyVmomi import vim, vmodl

from .fake_inventory import Inventory, call, use

ROOT = vim.Folder("group-d1")
FOLDER = vim.Folder("group-v2")
ADMIN = NS(roleId=-1, system=True, name="Admin", privilege=["Authorization.ModifyPermissions"])
READ = NS(roleId=-2, system=True, name="ReadOnly", privilege=["System.Read", "System.View"])


def grant(principal: str, role: int = -2, **extra: Any) -> Any:
    base = {"entity": ROOT, "principal": principal, "group": True, "roleId": role}
    return NS(**(base | {"propagate": True} | extra))


async def audit(
    monkeypatch: pytest.MonkeyPatch,
    grants: list[Any],
    roles: tuple[Any, ...] = (),
    granted: tuple[str, ...] | Exception = ("System.Read", "System.View"),
    **kwargs: Any,
) -> Any:
    inv = Inventory()
    inv.add(ROOT, {"name": "Datacenters"})
    inv.add(FOLDER, {"name": "Apps"})
    use(monkeypatch, inv)

    def fetch(entities: Any, userName: str) -> Any:
        if isinstance(granted, Exception):
            raise granted
        return [NS(privAvailability=[NS(privId=p, isGranted=True) for p in granted])]

    from vcenter_mcp.tools import _common

    content = _common.get_client("t", tls=None)._si.content  # type: ignore[arg-type, union-attr]
    content.rootFolder = ROOT
    content.sessionManager = NS(currentSession=NS(userName="VSPHERE.LOCAL\\svc"))
    content.authorizationManager = NS(
        roleList=[ADMIN, READ, *roles],
        RetrieveAllPermissions=lambda: grants,
        FetchUserPrivilegeOnEntities=fetch,
    )
    return await call("audit_permissions", **kwargs)


def checks(out: dict[str, Any]) -> dict[str, list[str]]:
    return {g["check"]: [i["name"] for i in g["items"]] for g in out["findings"]}


async def test_read_only_grants(monkeypatch: pytest.MonkeyPatch) -> None:
    out = await audit(monkeypatch, [grant("CORP\\ops")])
    assert out["status"] == "no_findings", out
    assert any("global permissions" in x.lower() for x in out["not_checked"])


async def test_admin_grants(monkeypatch: pytest.MonkeyPatch) -> None:
    uuid = "0f1e2d3c-0000-1111-2222-333344445555"
    grants = [
        grant("CORP\\admins", -1),
        grant("CORP\\pat", -1, group=False, entity=FOLDER),
        grant(f"VSPHERE.LOCAL\\vpxd-{uuid}", -1, group=False),
    ]
    out = await audit(monkeypatch, grants)
    assert checks(out) == {
        "admin_user": ["CORP\\pat"],
        "admin_group": ["CORP\\admins"],
        "admin_service": [f"VSPHERE.LOCAL\\vpxd-{uuid}"],
    }
    assert out["findings"][0]["items"][0]["entity"] == "Apps"


async def test_custom_roles(monkeypatch: pytest.MonkeyPatch) -> None:
    lead = NS(roleId=10, system=False, name="Lead", privilege=["Authorization.ModifyRoles"])
    run = NS(
        roleId=11, system=False, name="Run", privilege=["VirtualMachine.GuestOperations.Execute"]
    )
    grants = [grant("CORP\\leads", 10), grant("CORP\\ops")]
    out = await audit(monkeypatch, grants, (lead, run))
    assert checks(out) == {
        "admin_group": ["CORP\\leads"],
        "sensitive_role": ["Lead", "Run"],
        "unused_role": ["Run"],
    }


async def test_root_grant_that_does_not_propagate(monkeypatch: pytest.MonkeyPatch) -> None:
    out = await audit(monkeypatch, [grant("CORP\\ops", propagate=False)])
    assert checks(out) == {"root_not_propagated": ["CORP\\ops"]}


async def test_own_account_can_write(monkeypatch: pytest.MonkeyPatch) -> None:
    granted = ("System.Read", "Global.Licenses", "VirtualMachine.State.CreateSnapshot")
    out = await audit(monkeypatch, [grant("CORP\\ops")], granted=granted)
    item = out["findings"][0]["items"][0]
    assert out["findings"][0]["check"] == "own_account_writes"
    assert "CreateSnapshot" in item["detail"] and "Licenses" not in item["detail"]


async def test_unknowns_are_incomplete(monkeypatch: pytest.MonkeyPatch) -> None:
    out = await audit(monkeypatch, [])
    assert out["status"] == "incomplete"
    out = await audit(monkeypatch, [grant("CORP\\ops", entity=FOLDER)])  # nothing on the root
    assert out["status"] == "incomplete"
    out = await audit(monkeypatch, [grant("CORP\\ops", 99)])  # role not in the list
    assert out["status"] == "incomplete"
    for refused in ((), vmodl.fault.SystemError(), vim.fault.NoPermission()):
        out = await audit(monkeypatch, [grant("CORP\\ops")], granted=refused)
        assert out["status"] == "incomplete"


async def test_verbose_lists_every_grant(monkeypatch: pytest.MonkeyPatch) -> None:
    grants = [grant("CORP\\ops"), grant("CORP\\dev", entity=FOLDER)]
    out = await audit(monkeypatch, grants, verbose=True)
    assert out["assignments"]["total"] == 2
    row = out["assignments"]["items"][0]
    assert row["name"] == "CORP\\dev" and row["role"] == "ReadOnly" and row["entity"] == "Apps"
