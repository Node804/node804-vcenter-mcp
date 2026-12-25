"""get_performance and find_contention: the maths, the interval, and missing data."""

from __future__ import annotations

from typing import Any

import pytest
from pyVmomi import vim

from vcenter_mcp.vsphere import performance as P

from .fake_inventory import FakePerf, Inventory, call, host_props, use, vm_props

LEVELS = {
    "cpu.usage.average": (1, 3),
    "cpu.ready.summation": (1, 3),
    "cpu.costop.summation": (2, 3),
    "cpu.latency.average": (2, 3),
    "cpu.maxlimited.summation": (2, 3),
    "mem.usage.average": (1, 4),
    "mem.latency.average": (2, 4),
    "mem.vmmemctl.average": (1, 4),
    "mem.swapped.average": (2, 4),
    "mem.swapused.average": (2, 4),
    "mem.swapinRate.average": (1, 4),
    "disk.maxTotalLatency.latest": (1, 3),
    "disk.deviceLatency.average": (1, 3),
    "disk.kernelLatency.average": (2, 3),
    "virtualDisk.totalReadLatency.average": (1, 3),
    "virtualDisk.totalWriteLatency.average": (1, 3),
}
VM_COUNTERS = [m.counter for m in P.VM_METRICS]
HOST_COUNTERS = [m.counter for m in P.HOST_METRICS]


def quiet(moref: str, counters: list[str]) -> dict[tuple[str, str, str], list[int]]:
    return {
        (moref, c, "scsi0:0" if c.startswith("virtualDisk") else ""): [0, 0, 0] for c in counters
    }


def build(data: dict[Any, list[int]], level: int = 1) -> tuple[Inventory, FakePerf]:
    inv = Inventory()
    cluster = inv.add(vim.ClusterComputeResource("domain-c1"), {"name": "Prod"})
    host = inv.add(vim.HostSystem("host-1"), host_props("esx1", cluster))
    inv.add(vim.VirtualMachine("vm-1"), vm_props("sql01", host))
    perf = FakePerf(data, LEVELS, level)
    inv.perf = perf
    return inv, perf


def test_ready_percent_uses_interval_and_vcpus() -> None:
    # 2000 ms in a 20 s sample = 10% of the VM, 5% per vCPU with 2 vCPUs.
    assert P.convert("share", 2000, interval=20, vcpus=2) == 5.0
    # The same share of a 5-minute rollup is 15x the milliseconds.
    assert P.convert("share", 30000, interval=300, vcpus=2) == 5.0
    assert P.convert("percent", 2067, interval=20, vcpus=1) == 20.67
    assert P.convert("kb_to_mb", 2048, interval=20, vcpus=1) == 2.0


async def test_realtime_performance(monkeypatch: pytest.MonkeyPatch) -> None:
    data = quiet("vm-1", VM_COUNTERS)
    data["vm-1", "cpu.ready.summation", ""] = [2000, -1, 6000]
    data["vm-1", "virtualDisk.totalReadLatency.average", "scsi0:1"] = [30, 30, 60]
    inv, _ = build(data)
    use(monkeypatch, inv)
    out = await call("get_performance", entity="sql01")
    assert out["interval"] == {"name": "Real-time", "seconds": 20, "stats_level": "all"}
    ready = out["metrics"]["cpu_ready_pct"]
    # -1 means "no sample": it is dropped, not averaged in.
    assert (ready["avg"], ready["max"], ready["latest"], ready["samples"]) == (10.0, 15.0, 15.0, 2)
    assert ready["max_at"] == "2026-11-26T12:00:00Z"
    assert out["metrics"]["disk_read_latency_ms"]["device"] == "scsi0:1"
    assert out["metrics"]["disk_read_latency_ms"]["avg"] == 40.0
    assert out["vcpu"] == 2 and "unavailable" not in out
    assert any("KB" in p["rule"] for p in out["problems"])


async def test_history_below_stats_level_is_unavailable_not_zero(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    inv, perf = build(quiet("vm-1", VM_COUNTERS), level=1)
    use(monkeypatch, inv)
    out = await call("get_performance", entity="vm-1", hours=12)
    assert out["interval"] == {"name": "Past day", "seconds": 300, "stats_level": 1}
    gaps = {u["item"]: u["reason"] for u in out["unavailable"]}
    assert "cpu_costop_pct" in gaps and "level 2" in gaps["cpu_costop_pct"]
    assert "cpu_costop_pct" not in out["metrics"]
    assert perf.queries[0][0].intervalId == 300


async def test_older_window_uses_a_retained_interval(monkeypatch: pytest.MonkeyPatch) -> None:
    inv, perf = build(quiet("vm-1", VM_COUNTERS), level=4)
    use(monkeypatch, inv)
    out = await call("get_performance", entity="vm-1", hours=1, end_hours_ago=48)
    assert out["interval"]["name"] == "Past week"
    assert out["window"]["end"] == "2026-11-24T12:00:00Z"
    assert perf.queries[0][0].endTime.day == 24
    perf.historicalInterval = []
    assert "error" in await call("get_performance", entity="vm-1", hours=12)


async def test_no_samples_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    inv, _ = build({})
    use(monkeypatch, inv)
    out = await call("get_performance", entity="sql01")
    assert "No performance samples" in out["error"] and out["power_state"] == "poweredOn"


async def test_unreadable_vcpu_count_gives_no_ready_figure(monkeypatch: pytest.MonkeyPatch) -> None:
    inv, _ = build(quiet("vm-1", VM_COUNTERS))
    obj, props, _ = inv.objects["vm-1"]
    inv.add(obj, props, denied=("config.hardware.numCPU",))
    use(monkeypatch, inv)
    out = await call("get_performance", entity="vm-1")
    assert "cpu_ready_pct" not in out["metrics"] and out["partial"] is True
    assert "cpu_ready_pct" in {u["item"] for u in out["unavailable"]}


async def test_host_performance(monkeypatch: pytest.MonkeyPatch) -> None:
    data = quiet("host-1", HOST_COUNTERS)
    data["host-1", "disk.deviceLatency.average", "naa.1"] = [40, 40, 40]
    inv, _ = build(data)
    use(monkeypatch, inv)
    out = await call("get_performance", entity="esx1", entity_type="host")
    assert out["metrics"]["disk_device_latency_ms"]["device"] == "naa.1"
    assert "cpu_ready_pct" not in out["metrics"]


async def test_contention_none_found_needs_full_data(monkeypatch: pytest.MonkeyPatch) -> None:
    data = quiet("vm-1", VM_COUNTERS) | quiet("host-1", HOST_COUNTERS)
    inv, _ = build(data)
    use(monkeypatch, inv)
    out = await call("find_contention")
    assert out["status"] == "no_contention_found"
    assert out["checked"] == {"vms": 1, "hosts": 1}

    inv.add(vim.VirtualMachine("vm-2"), vm_props("new", inv.objects["host-1"][0]))
    out = await call("find_contention")
    assert out["status"] == "incomplete"
    assert out["unavailable"][0]["moref"] == "vm-2"


async def test_contention_missing_counter_is_incomplete(monkeypatch: pytest.MonkeyPatch) -> None:
    data = quiet("vm-1", VM_COUNTERS) | quiet("host-1", HOST_COUNTERS)
    del data["vm-1", "cpu.costop.summation", ""]
    inv, _ = build(data)
    use(monkeypatch, inv)
    out = await call("find_contention")
    assert out["status"] == "incomplete"
    assert "cpu_costop_pct" in out["unavailable"][0]["reason"]


async def test_contention_flags_and_ranks(monkeypatch: pytest.MonkeyPatch) -> None:
    data = quiet("vm-1", VM_COUNTERS) | quiet("host-1", HOST_COUNTERS)
    data["vm-1", "cpu.ready.summation", ""] = [4800, 4800, 4800]  # 12% per vCPU
    data["vm-1", "cpu.costop.summation", ""] = [1600, 1600, 1600]  # 4% per vCPU
    data["vm-1", "mem.swapinRate.average", ""] = [500, 500, 500]
    inv, _ = build(data)
    use(monkeypatch, inv)
    out = await call("find_contention", cluster="Prod")
    assert out["status"] == "contention_found"
    found = {(p["evidence"]["metric"], p["severity"]) for p in out["problems"]}
    assert ("cpu_ready_pct", "critical") in found
    assert ("cpu_costop_pct", "warning") in found
    assert ("mem_swap_in_kbps", "critical") in found
    assert all(p["rule"] for p in out["problems"])
    assert out["highest_cpu_ready"][0] == {"name": "sql01", "moref": "vm-1", "avg": 12.0}


async def test_contention_scope_and_unreachable_hosts(monkeypatch: pytest.MonkeyPatch) -> None:
    inv, _ = build(quiet("vm-1", VM_COUNTERS))
    use(monkeypatch, inv)
    assert "error" in await call("find_contention", cluster="Nope")
    obj, props, _ = inv.objects["host-1"]
    inv.add(obj, {**props, "runtime.connectionState": "notResponding"})
    out = await call("find_contention")
    assert out["status"] == "incomplete"
    assert {u["moref"] for u in out["unavailable"]} == {"host-1", "vm-1"}


async def test_contention_empty_inventory_is_incomplete(monkeypatch: pytest.MonkeyPatch) -> None:
    use(monkeypatch, Inventory())
    assert (await call("find_contention"))["status"] == "incomplete"


async def test_vm_deleted_mid_query_does_not_sink_the_batch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    inv, perf = build(quiet("vm-1", VM_COUNTERS) | quiet("host-1", HOST_COUNTERS))
    inv.add(vim.VirtualMachine("vm-2"), vm_props("gone", inv.objects["host-1"][0]))
    perf.gone = {"vm-2"}
    use(monkeypatch, inv)
    out = await call("find_contention")
    assert out["checked"]["vms"] == 1
    assert out["unavailable"][0]["moref"] == "vm-2"


async def test_single_vcpu_without_costop_is_not_a_gap(monkeypatch: pytest.MonkeyPatch) -> None:
    data = quiet("vm-1", VM_COUNTERS) | quiet("host-1", HOST_COUNTERS)
    del data["vm-1", "cpu.costop.summation", ""]
    inv, _ = build(data)
    inv.objects["vm-1"][1]["config.hardware.numCPU"] = 1
    use(monkeypatch, inv)
    assert (await call("find_contention"))["status"] == "no_contention_found"
    assert "unavailable" not in await call("get_performance", entity="vm-1")


async def test_one_silent_disk_is_a_gap(monkeypatch: pytest.MonkeyPatch) -> None:
    data = quiet("vm-1", VM_COUNTERS) | quiet("host-1", HOST_COUNTERS)
    data["vm-1", "virtualDisk.totalReadLatency.average", "scsi0:1"] = [-1, -1, -1]
    inv, _ = build(data)
    use(monkeypatch, inv)
    out = await call("find_contention")
    assert out["status"] == "incomplete" and "scsi0:1" in out["unavailable"][0]["reason"]
    out = await call("get_performance", entity="vm-1")
    assert out["metrics"]["disk_read_latency_ms"]["device"] == "scsi0:0"
    assert "scsi0:1" in out["unavailable"][0]["reason"]
