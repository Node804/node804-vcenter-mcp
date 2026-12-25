"""get_storage_paths and get_datastore_backing."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from pyVmomi import vim

from .fake_inventory import GIB, Inventory, call, host_props, use

NAA = "naa.600c0ff000"


def storage(states: list[str], *, local: bool = False, naa: str = NAA) -> dict[str, Any]:
    lun = SimpleNamespace(
        key="key-1",
        canonicalName=naa,
        lunType="disk",
        vendor="HPE     ",
        model="MSA 2060",
        localDisk=local,
        capacity=SimpleNamespace(block=2 * GIB, blockSize=512),
    )
    cdrom = SimpleNamespace(key="key-2", canonicalName="mpx.vmhba0", lunType="cdrom")
    paths = [
        SimpleNamespace(name=f"vmhba{i % 2 + 1}:C0:T{i}:L3", state=s, pathState=s, isWorkingPath=1)
        for i, s in enumerate(states)
    ]
    units = [
        SimpleNamespace(
            id="u1",
            lun="key-1",
            path=paths,
            policy=SimpleNamespace(policy="VMW_PSP_RR"),
            storageArrayTypePolicy=SimpleNamespace(policy="VMW_SATP_ALUA"),
        ),
        SimpleNamespace(
            id="u2", lun="key-2", path=paths[:1], policy=None, storageArrayTypePolicy=None
        ),
    ]
    return {
        "config.storageDevice.multipathInfo": SimpleNamespace(lun=units),
        "config.storageDevice.scsiLun": [lun, cdrom],
    }


def mount(host: Any, accessible: bool = True) -> Any:
    info = SimpleNamespace(
        accessible=accessible,
        mounted=True,
        accessMode="readWrite",
        inaccessibleReason=None if accessible else "AllPathsDown_Start",
    )
    return SimpleNamespace(key=host, mountInfo=info)


def build(esx1: dict[str, Any], esx2: dict[str, Any], *, esx2_accessible: bool = True) -> Inventory:
    inv = Inventory()
    h1 = inv.add(vim.HostSystem("host-1"), host_props("esx1", **esx1))
    h2 = inv.add(vim.HostSystem("host-2"), host_props("esx2", **esx2))
    vmfs = SimpleNamespace(
        uuid="abc", version="6.82", extent=[SimpleNamespace(diskName=NAA, partition=1)]
    )
    inv.add(
        vim.Datastore("datastore-1"),
        {
            "name": "MSA-A",
            "summary.type": "VMFS",
            "summary.capacity": 1000 * GIB,
            "summary.freeSpace": 500 * GIB,
            "info": SimpleNamespace(vmfs=vmfs),
            "host": [mount(h1), mount(h2, esx2_accessible)],
        },
    )
    return inv


async def test_healthy_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    use(monkeypatch, build(storage(["active"] * 4), storage(["active"] * 4)))
    out = await call("get_storage_paths")
    assert out["status"] == "no_problems_found" and out["problems"] == []
    assert out["checked"] == {"hosts": 2, "luns": 2, "paths": {"active": 8}}
    assert "items" not in out
    row = (await call("get_storage_paths", verbose=True))["items"][0]
    assert row["naa"] == NAA and row["datastores"] == ["MSA-A"] and row["policy"] == "VMW_PSP_RR"


async def test_path_problems(monkeypatch: pytest.MonkeyPatch) -> None:
    use(monkeypatch, build(storage(["active", "dead"]), storage(["dead", "dead"])))
    out = await call("get_storage_paths")
    assert out["status"] == "problems_found"
    by_host = {p["evidence"]["host"]: p for p in out["problems"]}
    assert by_host["esx2"]["severity"] == "critical"
    assert "no usable path" in by_host["esx2"]["summary"]
    assert by_host["esx1"]["severity"] == "warning"
    assert by_host["esx1"]["evidence"]["dead_paths"] == ["vmhba2:C0:T1:L3"]


async def test_lost_path_that_vanished_shows_as_uneven(monkeypatch: pytest.MonkeyPatch) -> None:
    use(monkeypatch, build(storage(["active"] * 4), storage(["active"] * 2)))
    problems = (await call("get_storage_paths"))["problems"]
    assert len(problems) == 1 and problems[0]["evidence"]["host"] == "esx2"
    assert "fewer" in problems[0]["summary"]


async def test_single_local_disk_path_is_normal(monkeypatch: pytest.MonkeyPatch) -> None:
    local = storage(["active"], local=True, naa="naa.local")
    inv = build(local, storage(["active"]))
    datastore = inv.objects["datastore-1"][1]
    datastore["host"] = [m for m in datastore["host"] if m.key._moId == "host-2"]
    use(monkeypatch, inv)
    problems = (await call("get_storage_paths"))["problems"]
    assert [p["evidence"]["host"] for p in problems] == ["esx2"]


async def test_unreadable_or_unreachable_host_is_incomplete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    good = storage(["active"] * 4)
    use(monkeypatch, build(good, good | {"runtime.connectionState": "notResponding"}))
    out = await call("get_storage_paths")
    assert out["status"] == "incomplete" and out["unavailable"][0]["moref"] == "host-2"
    use(monkeypatch, build(good, {}))
    assert (await call("get_storage_paths"))["status"] == "incomplete"
    use(monkeypatch, Inventory())
    assert (await call("get_storage_paths"))["status"] == "incomplete"


async def test_paths_scoped_to_datastore(monkeypatch: pytest.MonkeyPatch) -> None:
    inv = build(storage(["active"] * 2), storage(["active"] * 2, naa="naa.other"))
    use(monkeypatch, inv)
    out = await call("get_storage_paths", datastore="MSA-A")
    assert out["checked"]["luns"] == 1
    # esx2 mounts the datastore but reports no device for it: unknown, not fine.
    assert out["status"] == "incomplete"
    inv.add(
        vim.Datastore("datastore-9"),
        {"name": "NFS", "info": SimpleNamespace(nas=SimpleNamespace(remoteHost="nas"))},
    )
    use(monkeypatch, inv)
    assert "no block device" in (await call("get_storage_paths", datastore="NFS"))["error"]


async def test_datastore_backing(monkeypatch: pytest.MonkeyPatch) -> None:
    inv = build(storage(["active", "dead"]), storage(["active"] * 2), esx2_accessible=False)
    use(monkeypatch, inv)
    for ident in ("MSA-A", "datastore-1", NAA, NAA.upper()):
        out = await call("get_datastore_backing", datastore=ident)
        assert out["name"] == "MSA-A"
    assert out["kind"] == "vmfs"
    ext = out["extents"][0]
    assert ext["naa"] == NAA and ext["vendor"] == "HPE" and ext["capacity_gb"] == 1024.0
    assert ext["lun_numbers"] == [3]
    hosts = {h["host"]: h for h in out["hosts"]}
    assert hosts["esx1"]["paths"] == {"active": 1, "dead": 1}
    assert hosts["esx2"]["accessible"] is False
    assert any("esx2" in p["summary"] and p["severity"] == "critical" for p in out["problems"])


async def test_nfs_backing_and_unknown_naa(monkeypatch: pytest.MonkeyPatch) -> None:
    inv = Inventory()
    nas = SimpleNamespace(remoteHost="nas1", remotePath="/vol", type="NFS41", userName="svc")
    inv.add(
        vim.Datastore("datastore-9"),
        {"name": "NFS", "summary.type": "NFS41", "info": SimpleNamespace(nas=nas), "host": []},
    )
    use(monkeypatch, inv)
    out = await call("get_datastore_backing", datastore="NFS")
    assert out["kind"] == "nfs" and out["nfs"]["remote_path"] == "/vol"
    assert "svc" not in str(out)
    assert "error" in await call("get_datastore_backing", datastore="naa.unknown")


async def test_backing_withheld_is_partial(monkeypatch: pytest.MonkeyPatch) -> None:
    inv = build(storage(["active"]), storage(["active"]))
    obj, props, _ = inv.objects["datastore-1"]
    inv.add(obj, props, denied=("info",))
    use(monkeypatch, inv)
    out = await call("get_datastore_backing", datastore="MSA-A")
    assert out["partial"] is True and out["kind"] == "unknown"


async def test_lun_absent_from_a_host_that_mounts_it(monkeypatch: pytest.MonkeyPatch) -> None:
    gone = storage(["active"] * 2)
    gone["config.storageDevice.multipathInfo"].lun = []
    use(monkeypatch, build(storage(["active"] * 2), gone))
    # Listed, but without path details: unknown rather than a proven fault.
    out = await call("get_storage_paths")
    assert out["status"] == "incomplete" and out["problems"] == []
    assert NAA in out["unavailable"][0]["reason"]

    gone["config.storageDevice.scsiLun"] = []
    use(monkeypatch, build(storage(["active"] * 2), gone))
    for scope in ({}, {"datastore": "MSA-A"}, {"host": "esx2"}):
        out = await call("get_storage_paths", **scope)
        assert out["status"] != "no_problems_found"
        problem = out["problems"][0]
        assert problem["severity"] == "critical" and problem["entity"] == "esx2"
        assert NAA in problem["summary"] and "MSA-A" in problem["summary"]
    backing = await call("get_datastore_backing", datastore="MSA-A")
    assert any(p["entity"] == "esx2" and NAA in p["summary"] for p in backing["problems"])


async def test_datastore_without_mount_list_is_incomplete(monkeypatch: pytest.MonkeyPatch) -> None:
    inv = build(storage(["active"] * 2), storage(["active"] * 2))
    del inv.objects["datastore-1"][1]["host"]
    use(monkeypatch, inv)
    assert (await call("get_storage_paths"))["status"] == "incomplete"


async def test_vmfs_without_extents_is_incomplete(monkeypatch: pytest.MonkeyPatch) -> None:
    inv = build(storage(["active"] * 2), storage(["active"] * 2))
    inv.objects["datastore-1"][1]["info"].vmfs.extent = []
    use(monkeypatch, inv)
    assert (await call("get_storage_paths"))["status"] == "incomplete"
    assert (await call("get_datastore_backing", datastore="MSA-A"))["unavailable"]


@pytest.mark.parametrize("prop", ["host", "info"])
async def test_backing_names_an_unset_property(monkeypatch: pytest.MonkeyPatch, prop: str) -> None:
    inv = Inventory()
    nas = SimpleNamespace(remoteHost="nas1", remotePath="/vol", type="NFS")
    props = {"name": "NFS", "summary.type": "NFS", "info": SimpleNamespace(nas=nas), "host": []}
    del props[prop]
    inv.add(vim.Datastore("datastore-9"), props)
    use(monkeypatch, inv)
    assert (await call("get_datastore_backing", datastore="NFS"))["unavailable"]


async def test_backing_with_unknown_mount_state(monkeypatch: pytest.MonkeyPatch) -> None:
    inv = build(storage(["active"] * 2), storage(["active"] * 2))
    inv.objects["datastore-1"][1]["host"][1].mountInfo.accessible = None
    use(monkeypatch, inv)
    out = await call("get_datastore_backing", datastore="MSA-A")
    assert out["problems"] == [] and out["unavailable"][0]["item"] == "esx2"
