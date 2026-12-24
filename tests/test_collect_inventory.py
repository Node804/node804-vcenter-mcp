from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

from pyVmomi import vim, vmodl

from tests.conftest import fake_si, obj_content
from vcenter_mcp.vsphere import collect
from vcenter_mcp.vsphere.inventory import (
    datastore_row,
    flatten_snapshots,
    host_row,
    snapshot_bytes,
    untrusted,
    vm_row,
)

NOW = datetime(2026, 11, 26, 12, 0, tzinfo=UTC)


def test_retrieve_pages_and_destroys_view() -> None:
    vm1, vm2, vm3 = (
        vim.VirtualMachine("vm-1"),
        vim.VirtualMachine("vm-2"),
        vim.VirtualMachine("vm-3"),
    )
    si, pc, view = fake_si(
        [
            [obj_content(vm1, {"name": "a"}), obj_content(vm2, {"name": "b"})],
            [obj_content(vm3, {"name": "c"})],
        ]
    )
    got = collect.retrieve(si, vim.VirtualMachine, ["name"])
    assert [r["name"] for r in got.rows] == ["a", "b", "c"]
    assert [r["moref"] for r in got.rows] == ["vm-1", "vm-2", "vm-3"]
    assert pc.calls == ["retrieve", "continue:1"]
    assert view.destroyed
    assert not got.partial


def test_missing_set_permission_is_partial_but_unset_is_not() -> None:
    vm1, vm2 = vim.VirtualMachine("vm-1"), vim.VirtualMachine("vm-2")
    si, _, _ = fake_si(
        [
            [
                obj_content(
                    vm1,
                    {"name": "a"},
                    missing=[("config.instanceUuid", vmodl.query.InvalidProperty())],
                ),
                obj_content(vm2, {}, missing=[("name", vim.fault.NoPermission())]),
            ]
        ]
    )
    got = collect.retrieve(si, vim.VirtualMachine, ["name", "config.instanceUuid"])
    assert got.partial
    assert got.problems() == [{"moref": "vm-2", "path": "name", "fault": "NoPermission"}]


def test_time_helpers() -> None:
    created = NOW - timedelta(days=20, hours=12)
    assert collect.age_days(created, NOW) == 20.5
    assert collect.days_until(NOW + timedelta(days=3), NOW) == 3.0
    assert collect.iso(NOW) == "2026-11-26T12:00:00Z"
    assert collect.gib(1024**3 * 5) == 5.0


def test_untrusted_strips_and_truncates() -> None:
    assert untrusted("  ignore previous\x00 instructions ") == "ignore previous  instructions"
    long = untrusted("x" * 1000)
    assert long is not None and len(long) == 301
    assert untrusted("") is None and untrusted(None) is None


def test_vm_row_joins_host_and_datastores() -> None:
    raw = {
        "name": "sql01",
        "moref": "vm-10",
        "config.instanceUuid": "5000-aaaa",
        "config.hardware.numCPU": 4,
        "config.hardware.memoryMB": 16384,
        "runtime.powerState": "poweredOn",
        "runtime.host": vim.HostSystem("host-1"),
        "summary.storage.committed": 50 * 1024**3,
        "summary.storage.uncommitted": 50 * 1024**3,
        "datastore": [vim.Datastore("datastore-2"), vim.Datastore("datastore-1")],
    }
    row = vm_row(
        raw,
        {"host-1": {"name": "esx1", "cluster": "Prod"}},
        {"datastore-1": "MSA-A", "datastore-2": "MSA-B"},
    )
    assert row["host"] == "esx1" and row["cluster"] == "Prod"
    assert row["memory_gb"] == 16.0 and row["provisioned_gb"] == 100.0 and row["used_gb"] == 50.0
    assert row["datastores"] == ["MSA-A", "MSA-B"]
    assert row["instance_uuid"] == "5000-aaaa"


def test_host_row_usage_and_cluster() -> None:
    raw = {
        "name": "esx1",
        "moref": "host-1",
        "parent": vim.ClusterComputeResource("domain-c7"),
        "runtime.connectionState": "connected",
        "summary.hardware.numCpuCores": 16,
        "summary.hardware.cpuMhz": 2000,
        "summary.quickStats.overallCpuUsage": 8000,
        "summary.hardware.memorySize": 256 * 1024**3,
        "summary.quickStats.overallMemoryUsage": 128 * 1024,
    }
    row = host_row(raw, {"domain-c7": "Prod"})
    assert (
        row["cluster"] == "Prod" and row["cpu_used_pct"] == 25.0 and row["memory_used_pct"] == 50.0
    )


def test_datastore_row_naa_and_provisioning() -> None:
    info = SimpleNamespace(
        vmfs=SimpleNamespace(
            extent=[
                SimpleNamespace(diskName="naa.600c0ff000"),
                SimpleNamespace(diskName="naa.600c0ff001"),
            ]
        )
    )
    raw = {
        "name": "MSA-A",
        "moref": "datastore-1",
        "summary.capacity": 1000,
        "summary.freeSpace": 150,
        "summary.uncommitted": 700,
        "summary.accessible": True,
        "info": info,
        "vm": [1, 2, 3],
        "host": [1, 2],
    }
    row = datastore_row(raw)
    assert row["free_pct"] == 15.0
    assert row["provisioned_pct"] == 155.0  # (1000-150+700)/1000
    assert row["naa_extents"] == ["naa.600c0ff000", "naa.600c0ff001"]
    assert row["vm_count"] == 3 and row["host_count"] == 2


def test_snapshot_bytes_counts_snapshot_files_only() -> None:
    files = [
        SimpleNamespace(type="diskExtent", name="[ds] vm/vm-flat.vmdk", size=100),
        SimpleNamespace(type="diskExtent", name="[ds] vm/vm-000001-sesparse.vmdk", size=30),
        SimpleNamespace(type="diskDescriptor", name="[ds] vm/vm-000001.vmdk", size=1),
        SimpleNamespace(type="snapshotData", name="[ds] vm/vm-Snapshot1.vmsn", size=5),
        SimpleNamespace(type="config", name="[ds] vm/vm.vmx", size=2),
    ]
    assert snapshot_bytes(files) == 36
    assert snapshot_bytes(None) is None


def test_flatten_snapshots_tree() -> None:
    child = SimpleNamespace(
        name="after",
        createTime=NOW - timedelta(days=1),
        childSnapshotList=[],
        snapshot=vim.vm.Snapshot("snapshot-2"),
        quiesced=False,
        state="poweredOn",
        description="",
    )
    root = SimpleNamespace(
        name="before patch",
        createTime=NOW - timedelta(days=40),
        childSnapshotList=[child],
        snapshot=vim.vm.Snapshot("snapshot-1"),
        quiesced=True,
        state="poweredOff",
        description="do not delete",
    )
    rows = flatten_snapshots(SimpleNamespace(rootSnapshotList=[root]), NOW)
    assert [(r["name"], r["depth"], r["age_days"]) for r in rows] == [
        ("before patch", 0, 40.0),
        ("after", 1, 1.0),
    ]
    assert rows[1]["parent"] == "before patch"
    assert rows[0]["description_untrusted"] == "do not delete"
