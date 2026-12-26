"""audit_vms: hygiene checks, grouping, scope, and unknown data."""

from __future__ import annotations

from types import SimpleNamespace as NS
from typing import Any

import pytest
from pyVmomi import vim

from .fake_inventory import Inventory, call, host_props, use, vm_props

Dev = vim.vm.device
HOST = vim.HostSystem("host-1")


def alloc(limit: int | None = -1) -> Any:
    return NS(limit=limit, reservation=0)


def good(name: str, host: Any = HOST, **extra: Any) -> dict[str, Any]:
    return vm_props(
        name,
        host,
        **{
            "config.version": "vmx-20",
            "config.guestId": "ubuntu64Guest",
            "guest.guestId": "ubuntu64Guest",
            "config.hardware.device": [],
            "config.cpuAllocation": alloc(),
            "config.memoryAllocation": alloc(),
            "guest.toolsRunningStatus": "guestToolsRunning",
            "guest.toolsVersionStatus2": "guestToolsCurrent",
            **extra,
        },
    )


def inventory(*vms: dict[str, Any], denied: tuple[str, ...] = ()) -> Inventory:
    inv = Inventory()
    inv.add(HOST, host_props("esx1"))
    for i, props in enumerate(vms, 1):
        inv.add(vim.VirtualMachine(f"vm-{i}"), props, denied)
    return inv


def checks(out: dict[str, Any]) -> dict[str, list[str]]:
    return {g["check"]: [i["name"] for i in g["items"]] for g in out["findings"]}


async def test_clean_vm(monkeypatch: pytest.MonkeyPatch) -> None:
    use(monkeypatch, inventory(good("a")))
    out = await call("audit_vms")
    assert out["status"] == "no_findings" and out["findings"] == []
    assert out["checked"] == {"vms": 1, "templates": 0}
    assert out["not_checked"]


@pytest.mark.parametrize(
    ("change", "check"),
    [
        ({"runtime.connectionState": "orphaned"}, "connection_state"),
        ({"runtime.question": NS(text="x")}, "waiting_for_answer"),
        ({"guest.toolsVersionStatus2": "guestToolsNotInstalled"}, "tools_missing"),
        ({"guest.toolsRunningStatus": "guestToolsNotRunning"}, "tools_not_running"),
        ({"guest.toolsVersionStatus2": "guestToolsTooOld"}, "tools_unsupported"),
        ({"guest.toolsVersionStatus2": "guestToolsNeedUpgrade"}, "tools_outdated"),
        ({"runtime.toolsInstallerMounted": True}, "tools_installer_mounted"),
        ({"config.cpuAllocation": alloc(1000)}, "cpu_limit"),
        ({"config.memoryAllocation": alloc(1024)}, "memory_limit"),
        ({"config.version": "vmx-11"}, "old_hardware"),
        ({"config.guestId": "windows9_64Guest"}, "guest_os_mismatch"),
        (
            {
                "config.hardware.device": [
                    Dev.VirtualCdrom(connectable=Dev.VirtualDevice.ConnectInfo(connected=True))
                ]
            },
            "media_connected",
        ),
        ({"config.hardware.device": [Dev.VirtualE1000e()]}, "legacy_nic"),
        (
            {
                "config.hardware.device": [
                    Dev.VirtualVmxnet3(connectable=Dev.VirtualDevice.ConnectInfo(connected=False))
                ]
            },
            "nic_disconnected",
        ),
    ],
)
async def test_each_check(
    monkeypatch: pytest.MonkeyPatch, change: dict[str, Any], check: str
) -> None:
    use(monkeypatch, inventory(good("a", **change), good("b")))
    out = await call("audit_vms")
    assert out["status"] == "findings"
    assert checks(out) == {check: ["a"]}
    assert out["findings"][0]["rule"] and out["findings"][0]["count"] == 1


async def test_powered_off_vm_skips_running_checks(monkeypatch: pytest.MonkeyPatch) -> None:
    off = {
        "runtime.powerState": "poweredOff",
        "guest.toolsRunningStatus": "guestToolsNotRunning",
        "guest.toolsVersionStatus2": None,
    }
    use(monkeypatch, inventory(good("a", **off)))
    assert (await call("audit_vms"))["status"] == "no_findings"


async def test_duplicate_names(monkeypatch: pytest.MonkeyPatch) -> None:
    use(monkeypatch, inventory(good("a"), good("A"), good("c")))
    group = (await call("audit_vms"))["findings"][0]
    assert group["check"] == "duplicate_name" and group["count"] == 2


@pytest.mark.parametrize(
    "path",
    [
        "runtime.powerState",
        "config.hardware.device",
        "config.cpuAllocation",
        "guest.toolsRunningStatus",
    ],
)
async def test_unset_value_is_a_gap(monkeypatch: pytest.MonkeyPatch, path: str) -> None:
    props = good("a")
    del props[path]
    use(monkeypatch, inventory(props))
    out = await call("audit_vms")
    assert out["status"] == "incomplete" and out["unavailable"][0]["item"] == "a"


async def test_withheld_and_empty_are_incomplete(monkeypatch: pytest.MonkeyPatch) -> None:
    use(monkeypatch, inventory(good("a"), denied=("config.version",)))
    out = await call("audit_vms")
    assert out["status"] == "incomplete" and out["partial"] is True
    use(monkeypatch, Inventory())
    assert (await call("audit_vms"))["status"] == "incomplete"


async def test_one_check_is_paged(monkeypatch: pytest.MonkeyPatch) -> None:
    old = [good(f"vm{i:02}", **{"config.version": "vmx-9"}) for i in range(15)]
    use(monkeypatch, inventory(*old))
    out = await call("audit_vms")
    assert out["findings"][0]["count"] == 15 and len(out["findings"][0]["items"]) == 10
    page = {"limit": 5, "offset": 10}
    out = await call("audit_vms", check="old_hardware", pagination=page)
    assert [i["name"] for i in out["findings"][0]["items"]] == [f"vm{i}" for i in range(10, 15)]
    assert "next_offset" not in out
    assert "old_hardware" in (await call("audit_vms", check="nope"))["error"]


async def test_cluster_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    other = vim.HostSystem("host-2")
    old = {"config.version": "vmx-9"}
    inv = inventory(good("in", **old), good("out", other, **old), good("lost", None, **old))
    inv.add(other, host_props("esx2"))
    inv.add(vim.ClusterComputeResource("domain-c1"), {"name": "CL", "host": [HOST]})
    use(monkeypatch, inv)
    out = await call("audit_vms", cluster="CL")
    assert checks(out) == {"old_hardware": ["in"]}
    assert out["status"] == "incomplete" and out["unavailable"][0]["item"] == "lost"
