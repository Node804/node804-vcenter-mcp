"""list_clusters, get_cluster_capacity and check_maintenance_readiness."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from pyVmomi import vim

from .fake_inventory import GIB, Inventory, call, host_props, use, vm_props


def config(**over: Any) -> Any:
    policy = vim.cluster.FailoverResourcesAdmissionControlPolicy(
        cpuFailoverResourcesPercent=25, memoryFailoverResourcesPercent=25
    )
    base = {
        "dasConfig": SimpleNamespace(
            enabled=True, admissionControlEnabled=True, admissionControlPolicy=policy
        ),
        "drsConfig": SimpleNamespace(
            enabled=True, defaultVmBehavior="fullyAutomated", enableVmBehaviorOverrides=True
        ),
        "drsVmConfig": [],
        "rule": [],
        "group": [],
        "vsanConfigInfo": None,
    }
    return SimpleNamespace(**{**base, **over})


def build(n: int = 3, cfg: Any = None, **vm_extra: Any) -> Inventory:
    """``n`` hosts of 10 GHz / 100 GB, each 40% used, one VM on host-1."""
    inv = Inventory()
    cluster = vim.ClusterComputeResource("domain-c1")
    ds, net = vim.Datastore("datastore-1"), vim.Network("network-1")
    vmotion = SimpleNamespace(nicType="vmotion", selectedVnic=["vmotion.key-vmk1"])
    hosts = []
    for i in range(1, n + 1):
        host = vim.HostSystem(f"host-{i}")
        hosts.append(host)
        inv.add(
            host,
            host_props(
                f"esx{i}",
                cluster,
                network=[net],
                **{"config.virtualNicManagerInfo.netConfig": [vmotion]},
            ),
        )
    vm = vim.VirtualMachine("vm-1")
    props = {"datastore": [ds], "network": [net], "config.hardware.device": []} | vm_extra
    inv.add(vm, vm_props("app01", hosts[0], **props))
    inv.objects["host-1"][1]["vm"] = [vm]
    inv.add(
        ds,
        {
            "name": "MSA-A",
            "host": [
                SimpleNamespace(
                    key=h,
                    mountInfo=SimpleNamespace(
                        accessible=True, mounted=True, accessMode="readWrite"
                    ),
                )
                for h in hosts
            ],
        },
    )
    inv.add(net, {"name": "VLAN10"})
    inv.add(
        cluster,
        {
            "name": "Prod",
            "host": hosts,
            "overallStatus": "green",
            "configIssue": [],
            "configurationEx": cfg or config(),
            "summary": SimpleNamespace(
                totalCpu=n * 10000,
                totalMemory=n * 100 * GIB,
                numHosts=n,
                numEffectiveHosts=n,
                currentEVCModeKey="intel-broadwell",
                currentFailoverLevel=1,
            ),
        },
    )
    return inv


def change(inv: Inventory, ref: str, **props: Any) -> None:
    inv.objects[ref][1].update(props)


async def test_list_clusters(monkeypatch: pytest.MonkeyPatch) -> None:
    use(monkeypatch, build())
    out = await call("list_clusters")
    row = out["items"][0]
    assert row["name"] == "Prod" and row["hosts"] == 3 and row["ha_enabled"] is True
    assert row["drs_automation"] == "fullyAutomated"
    row = (await call("list_clusters", verbose=True))["items"][0]
    assert row["admission_control_policy"]["cpu_reserved_pct"] == 25


async def test_list_clusters_withheld_config_is_partial(monkeypatch: pytest.MonkeyPatch) -> None:
    inv = build()
    obj, props, _ = inv.objects["domain-c1"]
    inv.add(obj, props, denied=("configurationEx",))
    use(monkeypatch, inv)
    out = await call("list_clusters")
    assert out["partial"] is True and "ha_enabled" not in out["items"][0]


async def test_capacity_n_and_n_minus_1(monkeypatch: pytest.MonkeyPatch) -> None:
    inv = build()
    change(inv, "host-3", **{"summary.hardware.memorySize": 200 * GIB})
    use(monkeypatch, inv)
    out = await call("get_cluster_capacity", cluster="Prod")
    assert out["n"]["memory_gb"] == 400.0 and out["n"]["memory_used_pct"] == 30.0
    # The largest host is assumed to fail, not an average one.
    assert out["n_minus_1"]["memory_gb"] == 200.0
    assert out["n_minus_1"]["memory_used_pct"] == 60.0
    assert out["n_minus_1"]["cpu_used_pct"] == 60.0
    assert out["verdict"] == "fits"
    assert out["n"]["vcpu_per_core"] == 0.1


async def test_capacity_does_not_fit(monkeypatch: pytest.MonkeyPatch) -> None:
    use(monkeypatch, build(n=2))
    out = await call("get_cluster_capacity", cluster="Prod")
    assert out["n_minus_1"]["memory_used_pct"] == 80.0 and out["verdict"] == "tight"
    inv = build(n=2)
    change(inv, "host-1", **{"summary.quickStats.overallMemoryUsage": 70 * 1024})
    use(monkeypatch, inv)
    out = await call("get_cluster_capacity", cluster="Prod")
    assert out["verdict"] == "does_not_fit" and out["problems"][0]["rule"]
    use(monkeypatch, build(n=1))
    out = await call("get_cluster_capacity", cluster="Prod")
    assert out["verdict"] == "does_not_fit" and out["n_minus_1"]["hosts"] == 0


async def test_capacity_excludes_unusable_hosts(monkeypatch: pytest.MonkeyPatch) -> None:
    inv = build()
    change(inv, "host-3", **{"runtime.inMaintenanceMode": True})
    use(monkeypatch, inv)
    out = await call("get_cluster_capacity", cluster="Prod")
    assert out["n"]["hosts"] == 2 and out["hosts_excluded"][0]["name"] == "esx3"


@pytest.mark.parametrize("gap", ["usage", "disconnected", "state"])
async def test_capacity_unknown_when_usage_unknown(
    monkeypatch: pytest.MonkeyPatch, gap: str
) -> None:
    inv = build()
    if gap == "usage":
        del inv.objects["host-2"][1]["summary.quickStats.overallMemoryUsage"]
    elif gap == "disconnected":
        change(inv, "host-2", **{"runtime.connectionState": "notResponding"})
    else:
        obj, props, _ = inv.objects["host-2"]
        inv.add(obj, props, denied=("runtime.connectionState",))
    use(monkeypatch, inv)
    out = await call("get_cluster_capacity", cluster="Prod")
    assert out["verdict"] == "unknown" and out["unavailable"]


async def ready(monkeypatch: pytest.MonkeyPatch, inv: Inventory) -> dict[str, Any]:
    use(monkeypatch, inv)
    out: dict[str, Any] = await call("check_maintenance_readiness", host="esx1")
    return out


async def test_maintenance_ready(monkeypatch: pytest.MonkeyPatch) -> None:
    out = await ready(monkeypatch, build())
    assert out["verdict"] == "ready" and out["problems"] == []
    assert out["vms_to_move"] == 1 and out["not_checked"]


async def test_maintenance_incomplete_when_withheld(monkeypatch: pytest.MonkeyPatch) -> None:
    inv = build()
    obj, props, _ = inv.objects["vm-1"]
    inv.add(obj, props, denied=("config.hardware.device",))
    out = await ready(monkeypatch, inv)
    assert out["verdict"] == "incomplete" and out["partial"] is True


async def test_maintenance_device_blockers(monkeypatch: pytest.MonkeyPatch) -> None:
    pci = vim.vm.device.VirtualPCIPassthrough(
        key=1, backing=vim.vm.device.VirtualPCIPassthrough.DeviceBackingInfo()
    )
    out = await ready(monkeypatch, build(**{"config.hardware.device": [pci]}))
    assert out["verdict"] == "blocked"
    assert out["problems"][0]["moref"] == "vm-1" and "passthrough" in out["problems"][0]["summary"]

    cd = vim.vm.device.VirtualCdrom(
        key=2,
        backing=vim.vm.device.VirtualCdrom.AtapiBackingInfo(deviceName="cd"),
        connectable=vim.vm.device.VirtualDevice.ConnectInfo(
            connected=True, startConnected=True, allowGuestControl=True
        ),
    )
    out = await ready(monkeypatch, build(**{"config.hardware.device": [cd]}))
    assert out["verdict"] == "blocked"


async def test_maintenance_local_datastore_and_network(monkeypatch: pytest.MonkeyPatch) -> None:
    inv = build()
    mounts = inv.objects["datastore-1"][1]["host"]
    for m in mounts[1:]:
        m.mountInfo.accessible = False
    out = await ready(monkeypatch, inv)
    assert out["verdict"] == "blocked" and "MSA-A" in out["problems"][0]["summary"]

    inv = build()
    for ref in ("host-2", "host-3"):
        change(inv, ref, network=[])
    out = await ready(monkeypatch, inv)
    assert out["verdict"] == "blocked" and "VLAN10" in out["problems"][0]["summary"]


async def test_maintenance_rules(monkeypatch: pytest.MonkeyPatch) -> None:
    vm = vim.VirtualMachine("vm-1")
    rule = vim.cluster.VmHostRuleInfo(
        name="pin", enabled=True, mandatory=True, vmGroupName="v", affineHostGroupName="h"
    )
    groups = [
        vim.cluster.VmGroup(name="v", vm=[vm]),
        vim.cluster.HostGroup(name="h", host=[vim.HostSystem("host-1")]),
    ]
    out = await ready(monkeypatch, build(cfg=config(rule=[rule], group=groups)))
    assert out["verdict"] == "blocked" and "pin" in out["problems"][0]["summary"]

    others = [vim.VirtualMachine(f"vm-{i}") for i in (2, 3)]
    apart = vim.cluster.AntiAffinityRuleSpec(name="apart", enabled=True, vm=[vm, *others])
    inv = build(cfg=config(rule=[apart]))
    for i, other in enumerate(others, 2):
        inv.add(other, vm_props(f"other{i}", vim.HostSystem(f"host-{i}")))
    out = await ready(monkeypatch, inv)
    assert out["verdict"] == "blocked" and "apart" in out["problems"][0]["summary"]
    apart.enabled = False
    out = await ready(monkeypatch, build(cfg=config(rule=[apart])))
    assert out["verdict"] == "ready"


async def test_maintenance_without_drs_warns(monkeypatch: pytest.MonkeyPatch) -> None:
    drs = SimpleNamespace(
        enabled=False, defaultVmBehavior="fullyAutomated", enableVmBehaviorOverrides=True
    )
    out = await ready(monkeypatch, build(cfg=config(drsConfig=drs)))
    assert out["verdict"] == "ready_with_warnings"
    override = SimpleNamespace(key=vim.VirtualMachine("vm-1"), enabled=True, behavior="manual")
    out = await ready(monkeypatch, build(cfg=config(drsVmConfig=[override])))
    assert out["verdict"] == "ready_with_warnings" and out["problems"][0]["moref"] == "vm-1"


async def test_maintenance_capacity_and_state(monkeypatch: pytest.MonkeyPatch) -> None:
    inv = build(n=2)
    change(inv, "host-1", **{"summary.quickStats.overallMemoryUsage": 70 * 1024})
    assert (await ready(monkeypatch, inv))["verdict"] == "blocked"
    inv = build()
    change(inv, "host-1", **{"runtime.inMaintenanceMode": True})
    assert (await ready(monkeypatch, inv))["verdict"] == "already_in_maintenance"
    inv = build()
    change(inv, "host-1", **{"runtime.connectionState": "disconnected"})
    assert (await ready(monkeypatch, inv))["verdict"] == "blocked"
    inv = build()
    change(inv, "host-1", vm=[])
    assert (await ready(monkeypatch, inv))["verdict"] == "ready"


async def test_maintenance_needs_vmotion(monkeypatch: pytest.MonkeyPatch) -> None:
    inv = build()
    change(inv, "host-1", **{"config.virtualNicManagerInfo.netConfig": []})
    out = await ready(monkeypatch, inv)
    assert out["verdict"] == "blocked" and "vMotion" in out["problems"][0]["summary"]


@pytest.mark.parametrize("hidden", ["parent", "cluster_hosts"])
async def test_maintenance_hidden_cluster_is_incomplete_not_blocked(
    monkeypatch: pytest.MonkeyPatch, hidden: str
) -> None:
    inv = build()
    ref, path = ("host-1", "parent") if hidden == "parent" else ("domain-c1", "host")
    obj, props, _ = inv.objects[ref]
    inv.add(obj, props, denied=(path,))
    out = await ready(monkeypatch, inv)
    assert out["verdict"] == "incomplete" and out["problems"] == []
