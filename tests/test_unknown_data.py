"""Cluster verdicts when data is missing, or when no single host meets every need."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from pyVmomi import vim

from .fake_inventory import Inventory, call, use, vm_props
from .test_clusters import build, change, config, ready

VMOTION = "config.virtualNicManagerInfo.netConfig"
GOOD = ("ready", "ready_with_warnings")


def unset(inv: Inventory, ref: str, *paths: str) -> None:
    """Remove properties without a NoPermission fault, as vCenter does for unset ones."""
    for path in paths:
        del inv.objects[ref][1][path]


def deny(inv: Inventory, ref: str, *paths: str) -> None:
    obj, props, _ = inv.objects[ref]
    inv.add(obj, props, denied=paths)


def mounted_on(inv: Inventory, *refs: str) -> None:
    props = inv.objects["datastore-1"][1]
    props["host"] = [m for m in props["host"] if m.key._moId in refs]


def pin_to(*refs: str) -> Any:
    rule = vim.cluster.VmHostRuleInfo(
        name="pin", enabled=True, mandatory=True, vmGroupName="v", affineHostGroupName="h"
    )
    groups = [
        vim.cluster.VmGroup(name="v", vm=[vim.VirtualMachine("vm-1")]),
        vim.cluster.HostGroup(name="h", host=[vim.HostSystem(r) for r in refs]),
    ]
    return config(rule=[rule], group=groups)


# --- One destination must meet every need ---------------------------------------


async def test_storage_only_on_a_host_without_vmotion(monkeypatch: pytest.MonkeyPatch) -> None:
    inv = build()
    mounted_on(inv, "host-1", "host-2")
    change(inv, "host-2", **{VMOTION: []})
    out = await ready(monkeypatch, inv)
    assert out["verdict"] == "blocked" and "MSA-A" in out["problems"][0]["summary"]


async def test_rule_and_storage_share_no_host(monkeypatch: pytest.MonkeyPatch) -> None:
    inv = build(cfg=pin_to("host-3"))
    mounted_on(inv, "host-1", "host-2")
    out = await ready(monkeypatch, inv)
    assert out["verdict"] == "blocked"
    assert "rule 'pin'" in out["problems"][0]["summary"]


async def test_capacity_ignores_hosts_without_vmotion(monkeypatch: pytest.MonkeyPatch) -> None:
    inv = build()
    change(inv, "host-3", **{VMOTION: []})
    change(inv, "host-1", **{"summary.quickStats.overallMemoryUsage": 70 * 1024})
    out = await ready(monkeypatch, inv)
    assert out["verdict"] == "blocked" and "110% memory" in out["problems"][0]["summary"]


# --- Unknown is never ready -----------------------------------------------------


@pytest.mark.parametrize(
    ("ref", "path"),
    [
        ("vm-1", "config.hardware.device"),
        ("vm-1", "config.hardware.memoryMB"),
        ("vm-1", "datastore"),
        ("vm-1", "network"),
        ("vm-1", "runtime.connectionState"),
        ("vm-1", "runtime.toolsInstallerMounted"),
        ("host-1", "vm"),
        ("host-2", VMOTION),
        ("datastore-1", "host"),
    ],
)
async def test_unset_property_is_incomplete(
    monkeypatch: pytest.MonkeyPatch, ref: str, path: str
) -> None:
    inv = build(n=2)
    unset(inv, ref, path)
    out = await ready(monkeypatch, inv)
    assert out["verdict"] == "incomplete" and out["unavailable"]


async def test_running_vm_with_no_datastore_is_incomplete(monkeypatch: pytest.MonkeyPatch) -> None:
    out = await ready(monkeypatch, build(datastore=[]))
    assert out["verdict"] == "incomplete"


async def test_rule_group_that_cannot_be_found_is_incomplete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for missing in (0, 1):
        cfg = pin_to("host-2")
        del cfg.group[missing]
        assert (await ready(monkeypatch, build(cfg=cfg)))["verdict"] == "incomplete"


# --- Unknown is not a blocker either ----------------------------------------------


@pytest.mark.parametrize(
    ("ref", "path"),
    [("datastore-1", "host"), ("host-2", "network"), ("host-2", "runtime.connectionState")],
)
async def test_withheld_property_does_not_block(
    monkeypatch: pytest.MonkeyPatch, ref: str, path: str
) -> None:
    inv = build(n=2)
    deny(inv, ref, path)
    out = await ready(monkeypatch, inv)
    assert out["verdict"] == "incomplete"
    assert "critical" not in {p["severity"] for p in out["problems"]}


async def test_known_good_host_outweighs_an_unknown_one(monkeypatch: pytest.MonkeyPatch) -> None:
    inv = build()
    unset(inv, "host-3", "network")
    assert (await ready(monkeypatch, inv))["verdict"] == "ready"


async def test_hidden_cluster_member_is_incomplete(monkeypatch: pytest.MonkeyPatch) -> None:
    inv = build(n=1)
    inv.objects["domain-c1"][1]["summary"].numHosts = 3
    out = await ready(monkeypatch, inv)
    assert out["verdict"] == "incomplete" and out["problems"] == []


# --- Anti-affinity counts running members ------------------------------------------


def apart(*states: str | None) -> Inventory:
    """vm-1 must stay apart from one VM per state; two destinations remain."""
    vms = [vim.VirtualMachine("vm-1")]
    vms += [vim.VirtualMachine(f"vm-{i}") for i in range(2, len(states) + 2)]
    rule = vim.cluster.AntiAffinityRuleSpec(name="apart", enabled=True, vm=vms)
    inv = build(cfg=config(rule=[rule]))
    for i, (vm, state) in enumerate(zip(vms[1:], states, strict=True), 2):
        host = vim.HostSystem(f"host-{min(i, 3)}")
        inv.add(vm, vm_props(f"other{i}", host, **{"runtime.powerState": state}))
        if state is None:
            unset(inv, vm._moId, "runtime.powerState")
    return inv


@pytest.mark.parametrize(
    ("states", "verdict"),
    [
        (("poweredOff", "poweredOff"), "ready"),
        (("poweredOn", "poweredOff"), "ready"),
        (("poweredOn", "poweredOn"), "blocked"),
        (("poweredOn", None), "incomplete"),
    ],
)
async def test_anti_affinity(
    monkeypatch: pytest.MonkeyPatch, states: tuple[str | None, ...], verdict: str
) -> None:
    assert (await ready(monkeypatch, apart(*states)))["verdict"] == verdict


# --- Capacity -----------------------------------------------------------------------


async def capacity(monkeypatch: pytest.MonkeyPatch, inv: Inventory) -> dict[str, Any]:
    use(monkeypatch, inv)
    out: dict[str, Any] = await call("get_cluster_capacity", cluster="Prod")
    return out


async def test_capacity_with_hidden_hosts_is_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    inv = build()
    inv.objects["domain-c1"][1]["summary"].numHosts = 5
    out = await capacity(monkeypatch, inv)
    assert out["verdict"] == "unknown" and "5" in out["unavailable"][0]["reason"]


@pytest.mark.parametrize(
    ("path", "figure"),
    [
        ("config.hardware.numCPU", "vcpu_per_core"),
        ("config.hardware.memoryMB", "memory_configured_pct"),
        ("config.memoryAllocation.reservation", "memory_reserved_pct"),
        ("runtime.powerState", "memory_configured_pct"),
    ],
)
async def test_capacity_unset_vm_size_is_unknown_not_zero(
    monkeypatch: pytest.MonkeyPatch, path: str, figure: str
) -> None:
    inv = build()
    unset(inv, "vm-1", path)
    out = await capacity(monkeypatch, inv)
    assert out["verdict"] == "unknown" and out["n"][figure] is None


async def test_capacity_unset_vm_list_is_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    inv = build()
    unset(inv, "host-2", "vm")
    assert (await capacity(monkeypatch, inv))["verdict"] == "unknown"


async def test_capacity_ignores_size_of_powered_off_vms(monkeypatch: pytest.MonkeyPatch) -> None:
    inv = build(**{"runtime.powerState": "poweredOff"})
    unset(inv, "vm-1", "config.hardware.memoryMB")
    assert (await capacity(monkeypatch, inv))["verdict"] == "fits"


def test_mount_with_unknown_access_is_unknown() -> None:
    from vcenter_mcp.vsphere.maintenance import reachable

    def mount(accessible: bool | None, mode: str = "readWrite") -> Any:
        info = SimpleNamespace(accessible=accessible, mounted=True, accessMode=mode)
        return SimpleNamespace(key=vim.HostSystem("host-1"), mountInfo=info)

    assert reachable([mount(True)]) == {"host-1": True}
    assert reachable([mount(None)]) == {"host-1": None}
    assert reachable([mount(True, "readOnly")]) == {"host-1": False}
    assert reachable(None) is None


# --- Needs with the same label stay separate ------------------------------------------


async def test_two_networks_with_one_name_are_both_checked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    here, there = vim.Network("network-8"), vim.Network("network-9")
    inv = build(network=[here, there])
    for net in (here, there):
        inv.add(net, {"name": "VLAN10"})
    for ref in ("host-2", "host-3"):
        change(inv, ref, network=[there])
    assert (await ready(monkeypatch, inv))["verdict"] == "blocked"


async def test_rule_with_allowed_and_forbidden_groups(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = pin_to("host-1")
    cfg.rule[0].antiAffineHostGroupName = "bad"
    cfg.group.append(vim.cluster.HostGroup(name="bad", host=[vim.HostSystem("host-9")]))
    assert (await ready(monkeypatch, build(cfg=cfg)))["verdict"] == "blocked"


# --- Settings vCenter leaves unset --------------------------------------------------


def drs(**over: Any) -> Any:
    base = {
        "enabled": True,
        "defaultVmBehavior": "fullyAutomated",
        "enableVmBehaviorOverrides": True,
    }
    return SimpleNamespace(**{**base, **over})


@pytest.mark.parametrize("name", ["enabled", "defaultVmBehavior"])
async def test_unset_drs_setting_is_unknown_not_off(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    out = await ready(monkeypatch, build(cfg=config(drsConfig=drs(**{name: None}))))
    assert out["verdict"] == "incomplete" and out["problems"] == []


async def test_unset_override_switch_still_shows_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    override = SimpleNamespace(key=vim.VirtualMachine("vm-1"), enabled=True, behavior="manual")
    cfg = config(drsConfig=drs(enableVmBehaviorOverrides=None), drsVmConfig=[override])
    assert (await ready(monkeypatch, build(cfg=cfg)))["verdict"] == "ready_with_warnings"


async def test_rule_that_may_be_enabled_is_incomplete(monkeypatch: pytest.MonkeyPatch) -> None:
    pinned = pin_to("host-1")
    pinned.rule[0].enabled = None
    vms = [vim.VirtualMachine("vm-1"), vim.VirtualMachine("vm-2")]
    apart_rule = config(rule=[vim.cluster.AntiAffinityRuleSpec(name="apart", vm=vms)])
    for cfg in (pinned, apart_rule):
        out = await ready(monkeypatch, build(cfg=cfg))
        assert out["verdict"] == "incomplete" and out["problems"] == []


async def test_missing_cluster_summary_is_not_a_full_host_list(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    inv = build(n=1)
    unset(inv, "domain-c1", "summary")
    out = await ready(monkeypatch, inv)
    assert out["verdict"] == "incomplete" and out["problems"] == []
    inv = build()
    unset(inv, "domain-c1", "summary")
    assert (await capacity(monkeypatch, inv))["verdict"] == "unknown"


async def test_unread_cpu_model_is_unknown_not_different(monkeypatch: pytest.MonkeyPatch) -> None:
    inv = build()
    inv.objects["domain-c1"][1]["summary"].currentEVCModeKey = None
    unset(inv, "host-2", "summary.hardware.cpuModel")
    out = await ready(monkeypatch, inv)
    assert out["verdict"] == "incomplete" and out["problems"] == []


async def test_vcls_name_does_not_hide_a_blocker(monkeypatch: pytest.MonkeyPatch) -> None:
    inv = build(**{"config.hardware.device": [vim.vm.device.VirtualPCIPassthrough()]})
    change(inv, "vm-1", name="vCLS-app")
    out = await ready(monkeypatch, inv)
    assert out["verdict"] == "ready_with_warnings"
    problem = out["problems"][0]
    assert problem["severity"] == "warning" and "by name only" in problem["summary"]
