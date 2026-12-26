"""find_reclaimable_capacity and get_lifecycle_compliance."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace as NS
from typing import Any

import pytest
from pyVmomi import vim

from vcenter_mcp.client import VCenterError

from .fake_inventory import GIB, FakePerf, Inventory, call, host_props, use, vm_props

HOST = vim.HostSystem("host-1")
COUNTERS = {"cpu.usage.average": (1, 3), "mem.usage.average": (1, 3)}
WEEK = 336  # half-hour samples


def vm(name: str, **extra: Any) -> dict[str, Any]:
    return vm_props(
        name,
        HOST,
        **{"summary.storage.committed": 50 * GIB, "summary.storage.unshared": 40 * GIB, **extra},
    )


def snapshot(days: float) -> Any:
    node = NS(
        name="s",
        createTime=datetime.now(UTC) - timedelta(days=days),
        childSnapshotList=[],
        description="",
    )
    return NS(rootSnapshotList=[node])


def files(gib: int) -> list[Any]:
    return [NS(type="diskExtent", name="[ds] a/a-000001-delta.vmdk", size=gib * GIB)]


def inventory(*vms: dict[str, Any], cpu: int = 5000, mem: int = 5000, n: int = WEEK) -> Inventory:
    inv = Inventory()
    inv.add(HOST, host_props("esx1"))
    data = {}
    for i, props in enumerate(vms, 1):
        inv.add(vim.VirtualMachine(f"vm-{i}"), props)
        if props.get("runtime.powerState") == "poweredOn" and n:
            data[(f"vm-{i}", "cpu.usage.average", "")] = [cpu] * n
            data[(f"vm-{i}", "mem.usage.average", "")] = [mem] * n
    inv.perf = FakePerf(data, COUNTERS)
    return inv


def groups(out: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {g["check"]: g for g in out["findings"]}


async def test_nothing_to_reclaim(monkeypatch: pytest.MonkeyPatch) -> None:
    use(monkeypatch, inventory(vm("busy")))
    out = await call("find_reclaimable_capacity")
    assert out["status"] == "no_findings", out
    assert any("orphaned" in x.lower() for x in out["not_checked"])


async def test_off_vm_counts_snapshots_once(monkeypatch: pytest.MonkeyPatch) -> None:
    snap = {"snapshot": snapshot(40), "layoutEx.file": files(10)}
    off = vm("off", **{"runtime.powerState": "poweredOff", **snap})
    template = vm("tpl", **{"runtime.powerState": "poweredOff", "config.template": True})
    use(monkeypatch, inventory(off, vm("on", **snap), template))
    out = await call("find_reclaimable_capacity")
    found = groups(out)
    assert found["powered_off"]["items"][0]["reclaimable_gb"] == 40
    assert [i["name"] for i in found["old_snapshot"]["items"]] == ["on"]
    assert out["totals"]["storage_gb"] == 50 and out["checked"]["templates"] == 1


async def test_young_snapshot_is_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    use(monkeypatch, inventory(vm("on", snapshot=snapshot(1), **{"layoutEx.file": files(10)})))
    assert (await call("find_reclaimable_capacity"))["status"] == "no_findings"


async def test_oversized_from_peak(monkeypatch: pytest.MonkeyPatch) -> None:
    big = {"config.hardware.numCPU": 8, "config.hardware.memoryMB": 32768}
    use(monkeypatch, inventory(vm("idle", **big), cpu=1000, mem=1000))
    out = await call("find_reclaimable_capacity", days=7)
    found = groups(out)
    assert found["oversized_cpu"]["items"][0]["peak_pct"] == 10
    assert found["oversized_cpu"]["items"][0]["vcpu"] == 8
    assert found["oversized_memory"]["items"][0]["memory_gb"] == 32
    assert out["window"]["interval"]["name"] == "Past week"


@pytest.mark.parametrize("samples", [0, 20])
async def test_too_little_history_is_not_judged(
    monkeypatch: pytest.MonkeyPatch, samples: int
) -> None:
    use(monkeypatch, inventory(vm("new", **{"config.hardware.numCPU": 8}), cpu=100, n=samples))
    out = await call("find_reclaimable_capacity")
    assert out["status"] == "incomplete" and out["findings"] == []
    assert out["unavailable"][0]["item"] == "new"


async def test_empty_datastore(monkeypatch: pytest.MonkeyPatch) -> None:
    inv = inventory(vm("busy"))
    common = {"summary.capacity": 100 * GIB, "summary.freeSpace": 99 * GIB, "host": [NS(key=HOST)]}
    inv.add(vim.Datastore("datastore-1"), {"name": "empty", "vm": [], **common})
    inv.add(vim.Datastore("datastore-2"), {"name": "used", "vm": [1], **common})
    inv.add(vim.Datastore("datastore-3"), {"name": "unread", **common})
    use(monkeypatch, inv)
    out = await call("find_reclaimable_capacity")
    assert [i["name"] for i in groups(out)["empty_datastore"]["items"]] == ["empty"]
    assert out["status"] == "incomplete" and out["unavailable"][0]["item"] == "unread"


# --- Lifecycle ----------------------------------------------------------------


def result(status: str = "COMPLIANT", *, days: float = 0, **extra: Any) -> dict[str, Any]:
    scanned = datetime.now(UTC) - timedelta(days=days)
    return {
        "status": status,
        "impact": "NO_IMPACT",
        "scan_time": scanned.isoformat().replace("+00:00", "Z"),
        "compliant_hosts": ["host-1"],
        "non_compliant_hosts": [],
        "incompatible_hosts": [],
        "unavailable_hosts": [],
        **extra,
    }


async def lifecycle(monkeypatch: pytest.MonkeyPatch, compliance: Any, enabled: Any = True) -> Any:
    inv = Inventory()
    cluster = inv.add(vim.ClusterComputeResource("domain-c1"), {"name": "CL"})
    inv.add(HOST, {"name": "esx1", "parent": cluster})
    use(monkeypatch, inv)
    asked: list[str] = []

    def rest_get(path: str) -> Any:
        asked.append(path)
        value = compliance if path.endswith("/compliance") else {"enabled": enabled}
        if isinstance(value, Exception):
            raise value
        return value

    from vcenter_mcp.tools import _common

    _common.get_client("t", tls=None).rest_get = rest_get  # type: ignore[arg-type, union-attr, method-assign]
    out = await call("get_lifecycle_compliance")
    assert all(p.startswith("/api/esx/settings/clusters/domain-c1/") for p in asked)
    return out


async def test_compliant(monkeypatch: pytest.MonkeyPatch) -> None:
    out = await lifecycle(monkeypatch, result())
    assert out["status"] == "no_findings" and out["clusters"][0]["status"] == "COMPLIANT"


async def test_non_compliant_names_hosts(monkeypatch: pytest.MonkeyPatch) -> None:
    value = result("NON_COMPLIANT", impact="REBOOT_REQUIRED", non_compliant_hosts=["host-1"])
    out = await lifecycle(monkeypatch, value)
    item = groups(out)["non_compliant"]["items"][0]
    assert item["hosts"] == ["esx1"] and item["impact"] == "REBOOT_REQUIRED"


async def test_old_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    assert "old_scan" in groups(await lifecycle(monkeypatch, result(days=30)))


@pytest.mark.parametrize(
    ("compliance", "enabled"),
    [
        (VCenterError("none", kind="not_found", status=404), True),
        (VCenterError("denied", kind="http", status=403), True),
        (result("SOMETHING_NEW"), True),
        (result(scan_time=None), True),
        (result(unavailable_hosts=["host-1"]), True),
        ([], True),
        (result(), False),
        (result(), None),
    ],
)
async def test_unknown_is_never_compliant(
    monkeypatch: pytest.MonkeyPatch, compliance: Any, enabled: Any
) -> None:
    out = await lifecycle(monkeypatch, compliance, enabled)
    assert out["status"] == "incomplete" and out["unavailable"]


async def test_lost_connection_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    out = await lifecycle(monkeypatch, VCenterError("gone", kind="transport"))
    assert out["error_kind"] == "transport"


async def test_hosts_outside_clusters_and_no_clusters(monkeypatch: pytest.MonkeyPatch) -> None:
    inv = Inventory()
    inv.add(HOST, {"name": "alone", "parent": vim.ComputeResource("domain-s1")})
    use(monkeypatch, inv)
    out = await call("get_lifecycle_compliance")
    assert out["status"] == "incomplete"
    assert "alone" in {u["item"] for u in out["unavailable"]}
