"""Maintenance-mode readiness: can every running VM leave a host?

Pure analyzers over plain dicts and vSphere configuration objects. "critical" means a
blocker. A value that could not be read must be reported by the caller as unknown.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from pyVmomi import vim

from ..thresholds import SOURCES, TH, Thresholds
from .clusters import percent
from .collect import enum_str, moref
from .health import Problem, _p

NOT_CHECKED = (
    "backup jobs or snapshots in progress",
    "vSAN resync, object health and evacuation mode",
    "guest clusters and licensing tied to a host",
    "whether vMotion traffic actually passes between hosts",
    "whether VMs that share few possible hosts all fit on them together",
)

Device = vim.vm.device
Backing = vim.vm.device.VirtualDevice


def has_vmotion(raw: dict[str, Any]) -> bool | None:
    """Whether a VMkernel adapter is enabled for vMotion; None when not readable."""
    configs = raw.get("config.virtualNicManagerInfo.netConfig")
    if configs is None:
        return None
    return any(c.nicType == "vmotion" and c.selectedVnic for c in configs)


def _media_issue(device: Any, backing: Any) -> tuple[str, str] | None:
    connectable = getattr(device, "connectable", None)
    if not (connectable and connectable.connected):
        return None
    if isinstance(backing, Backing.RemoteDeviceBackingInfo):
        return "warning", "has a CD or floppy connected from a client"
    if isinstance(backing, Backing.DeviceBackingInfo):
        return "critical", "has a CD or floppy connected to the host's own drive"
    return None


def _device_issue(d: Any) -> tuple[str, str] | None:
    backing = getattr(d, "backing", None)
    if isinstance(d, Device.VirtualPCIPassthrough):
        if isinstance(backing, Device.VirtualPCIPassthrough.VmiopBackingInfo):
            return "warning", "has a vGPU: vMotion needs a compatible GPU and profile"
        return "critical", "has a PCI passthrough device, which blocks vMotion"
    if isinstance(d, Device.VirtualSriovEthernetCard):
        return "critical", "has an SR-IOV network adapter, which blocks vMotion"
    if isinstance(d, Device.VirtualUSB):
        return "warning", "has a USB device: vMotion works only if it was allowed for it"
    if isinstance(d, (Device.VirtualCdrom, Device.VirtualFloppy)):
        return _media_issue(d, backing)
    port = isinstance(d, (Device.VirtualSerialPort, Device.VirtualParallelPort))
    if port and isinstance(backing, Backing.DeviceBackingInfo):
        return "critical", "has a serial or parallel port on the host's own hardware"
    shared = ("virtualSharing", "physicalSharing")
    if isinstance(d, Device.VirtualSCSIController) and enum_str(d.sharedBus) in shared:
        return "warning", "shares a SCSI bus: check that its disks support vMotion"
    return None


def device_issues(devices: Iterable[Any]) -> list[tuple[str, str]]:
    """``(severity, text)`` for devices that tie a VM to its host."""
    return [issue for d in devices if (issue := _device_issue(d)) is not None]


@dataclass
class Findings:
    """Known problems, and what could not be determined."""

    problems: list[Problem] = field(default_factory=list)
    unknown: list[dict[str, Any]] = field(default_factory=list)

    def gap(self, item: Any, reason: str) -> None:
        self.unknown.append({"item": item, "reason": reason})

    def __iadd__(self, other: Findings) -> Findings:
        self.problems += other.problems
        self.unknown += other.unknown
        return self


@dataclass(frozen=True)
class HostRule:
    """A required VM-Host rule. ``None`` members mean the group could not be found."""

    name: str
    vms: frozenset[str | None] | None
    hosts: frozenset[str | None] | None
    affine: bool

    def allows(self, host: dict[str, Any]) -> bool | None:
        if self.hosts is None or host["moref"] is None:
            return None
        return (host["moref"] in self.hosts) == self.affine


@dataclass
class Move:
    """Everything needed to judge whether the running VMs can leave ``host``.

    ``destinations`` are usable hosts. ``maybes`` are hosts whose state could not be
    read: they may be usable, so they turn "nowhere to go" into "unknown". ``stuck``
    are hosts whose VMs cannot be moved to make room. ``reach`` maps a datastore to
    :func:`reachable`. ``members`` holds power state and host of anti-affinity VMs.
    """

    host: dict[str, Any]
    vms: list[dict[str, Any]]
    destinations: list[dict[str, Any]]
    maybes: list[dict[str, Any]]
    stuck: set[str | None]
    reach: dict[str, dict[str, bool | None] | None]
    names: dict[str, str]
    cfg: Any
    evc_off: bool
    members: dict[str, dict[str, Any]]

    @property
    def candidates(self) -> list[dict[str, Any]]:
        """Hosts that can receive a vMotion, or might."""
        return [d for d in self.destinations if d["vmotion"] is not False] + self.maybes


_VM_FIELDS = {
    "connection_state": "connection state",
    "tools_installer": "Tools installer state",
    "devices": "devices",
    "memory_mb": "memory size",
    "datastores": "datastores",
    "networks": "networks",
}


Need = tuple[str, list[bool | None]]
"""A label, and whether each candidate host has it (None = unknown)."""


def _needs(vm: dict[str, Any], move: Move, rules: list[HostRule]) -> list[Need]:
    """What the VM needs. A list, because two needs can have the same label."""
    hosts = move.candidates
    size = vm["memory_mb"]
    memory = [None if size is None or h["mem_mb"] is None else h["mem_mb"] >= size for h in hosts]
    needs: list[Need] = [("vMotion", [h["vmotion"] for h in hosts]), ("enough memory", memory)]
    for ds in vm["datastores"] or []:
        mounts = move.reach.get(ds)
        has = [
            None if mounts is None or h["moref"] is None else mounts.get(h["moref"], False)
            for h in hosts
        ]
        needs.append((f"datastore {move.names.get(ds) or ds}", has))
    for net in vm["networks"] or []:
        has = [None if h["networks"] is None else net in h["networks"] for h in hosts]
        needs.append((f"network {move.names.get(net) or net}", has))
    for rule in rules:
        if rule.vms is not None and vm["moref"] in rule.vms:
            needs.append((f"rule '{rule.name}'", [rule.allows(h) for h in hosts]))
    return needs


def _placement(needs: list[Need]) -> tuple[bool | None, str]:
    """Whether ONE host meets every need: True, False, or None when that is unknown."""
    per_host = list(zip(*(has for _, has in needs), strict=True))
    if any(all(row) for row in per_host):
        return True, ""
    if any(False not in row for row in per_host):
        open_needs = [label for label, row in needs if None in row]
        return None, f"Could not confirm a destination with {', '.join(open_needs)}."
    never = [label for label, row in needs if not any(x is not False for x in row)]
    if never:
        return False, f"cannot move: no other usable host provides {', '.join(never)}"
    wanted = ", ".join(label for label, _ in needs)
    return False, f"cannot move: no single usable host provides all of {wanted}"


def analyze_vm_move(vm: dict[str, Any], move: Move, rules: list[HostRule]) -> Findings:
    """Whether one powered-on VM can move to at least one destination.

    With no candidate hosts only the VM's own blockers are checked.
    """
    out = Findings()
    found: list[tuple[str, str, str]] = []
    if vm["connection_state"] not in (None, "connected"):
        text = f"is {vm['connection_state']} and cannot be moved"
        found.append(("critical", text, "VM is connected"))
    for severity, text in device_issues(vm["devices"] or []):
        found.append((severity, text, "no host-bound devices"))
    if vm["tools_installer"]:
        text = "has the VMware Tools installer mounted"
        found.append(("warning", text, "no Tools installer mounted"))
    # A running VM always has a datastore, so an empty list is not believable either.
    unread = [v for k, v in _VM_FIELDS.items() if vm[k] is None or (k, vm[k]) == ("datastores", [])]
    if unread:
        out.gap(vm["name"] or vm["moref"], f"Could not read its {', '.join(unread)}.")
    if move.candidates:
        fits, text = _placement(_needs(vm, move, rules))
        if fits is False:
            found.append(("critical", text, "one destination meets every need"))
        elif fits is None and not unread:
            out.gap(vm["name"] or vm["moref"], text)
    # vSphere powers its own vCLS VMs off during maintenance. Anyone can use that name,
    # so it softens a blocker to a warning and never clears it.
    system = str(vm["name"] or "").startswith("vCLS")
    note = " (looks like a vCLS system VM, by name only: confirm it)" if system else ""
    out.problems = [
        _p(
            "warning" if system else severity,
            "maintenance",
            f"VM {vm['name']} {text}{note}",
            entity=vm["name"],
            moref=vm["moref"],
            rule=rule,
            next_tool="get_vm_details",
        )
        for severity, text, rule in found
    ]
    return out


def _rule_problem(
    severity: str, text: str, rule: str, names: dict[str, str], ref: str | None = None
) -> Problem:
    entity = names.get(ref) if ref else None
    return _p(severity, "maintenance", text, entity=entity, moref=ref, rule=rule)


def _drs_findings(cfg: Any, names: dict[str, str]) -> Findings:
    """DRS off, not fully automated, or overridden for a VM: someone must move VMs."""
    out = Findings()
    need = "DRS fully automated"
    drs: Any = getattr(cfg, "drsConfig", None)
    enabled = getattr(drs, "enabled", None)
    if enabled is None:
        out.gap("DRS", "Whether DRS is on could not be read.")
        return out
    if not enabled:
        text = "DRS is off: every running VM must be moved by hand"
        out.problems.append(_rule_problem("warning", text, need, names))
        return out
    level = enum_str(drs.defaultVmBehavior)
    if level is None:
        out.gap("DRS", "Its automation level could not be read.")
    elif level != "fullyAutomated":
        text = f"DRS is {level}: moves need approval or must be made by hand"
        out.problems.append(_rule_problem("warning", text, need, names))
    if drs.enableVmBehaviorOverrides is False:
        return out
    for o in getattr(cfg, "drsVmConfig", None) or []:
        ref = moref(o.key)
        behavior = "disabled" if o.enabled is False else enum_str(o.behavior)
        if ref in names and behavior not in (None, "fullyAutomated"):
            text = f"VM {names[ref]} has a DRS override ({behavior})"
            out.problems.append(_rule_problem("warning", text, need, names, ref))
    return out


def _unclear_rules(cfg: Any) -> list[str]:
    """Rules that would matter here, but vCenter does not say whether they are enabled."""
    return [
        r.name or "unnamed"
        for r in getattr(cfg, "rule", None) or []
        if r.enabled is None
        and (
            isinstance(r, vim.cluster.AntiAffinityRuleSpec)
            or (isinstance(r, vim.cluster.VmHostRuleInfo) and r.mandatory)
        )
    ]


def _enabled_rules(cfg: Any, kind: Any) -> list[Any]:
    return [r for r in getattr(cfg, "rule", None) or [] if r.enabled and isinstance(r, kind)]


def host_rules(cfg: Any) -> list[HostRule]:
    """Required VM-Host rules. vCenter enforces them even with DRS off."""
    groups = {g.name: g for g in getattr(cfg, "group", None) or []}

    def members(group: str, kind: str) -> frozenset[str | None] | None:
        found = groups.get(group)
        return None if found is None else frozenset(moref(m) for m in getattr(found, kind) or [])

    out = []
    for rule in _enabled_rules(cfg, vim.cluster.VmHostRuleInfo):
        if not rule.mandatory:
            continue
        vms = members(rule.vmGroupName, "vm")
        for group, affine in (
            (rule.affineHostGroupName, True),
            (rule.antiAffineHostGroupName, False),
        ):
            if group:
                out.append(HostRule(rule.name, vms, members(group, "host"), affine))
    return out


def separated_vms(cfg: Any) -> list[Any]:
    """Every VM named by an enabled anti-affinity rule."""
    return [vm for r in _enabled_rules(cfg, vim.cluster.AntiAffinityRuleSpec) for vm in r.vm or []]


def _anti_affinity(rule: Any, move: Move, names: dict[str, str], drs_on: bool) -> Findings:
    """Running VMs that must stay apart, with too few hosts left to separate them."""
    out = Findings()
    refs = {moref(v) or "" for v in rule.vm or []}
    here = sorted(names.keys() & refs)
    if not here:
        return out
    running, unknown = 0, 0
    for ref in refs:
        member = move.members.get(ref, {"power": None, "host": None})
        if member["power"] is None:
            unknown += 1
        elif member["power"] == "poweredOn" and member["host"] not in move.stuck:
            running += 1
    slots = move.candidates
    sure = sum(1 for h in slots if h["vmotion"])
    if running > len(slots):
        text = (
            f"Rule '{rule.name}' keeps {running} running VMs apart, but only "
            f"{len(slots)} usable host(s) remain"
        )
        severity = "critical" if drs_on else "warning"
        need = "enough hosts for each separated VM"
        out.problems.append(_rule_problem(severity, text, need, names, here[0]))
    elif running + unknown > sure:
        out.gap(f"rule '{rule.name}'", "Could not confirm enough hosts to keep its VMs apart.")
    return out


def analyze_rules(move: Move, rules: list[HostRule]) -> Findings:
    """DRS automation and anti-affinity rules that stop VMs from leaving."""
    names = {v["moref"]: v["name"] for v in move.vms}
    drs_on = bool(getattr(getattr(move.cfg, "drsConfig", None), "enabled", None))
    out = _drs_findings(move.cfg, names)
    for name in _unclear_rules(move.cfg):
        out.gap(f"rule '{name}'", "Whether it is enabled could not be read.")
    for rule in rules:
        if rule.vms is None:
            out.gap(f"rule '{rule.name}'", "Its VM group was not found, so its VMs are unknown.")
    for rule in _enabled_rules(move.cfg, vim.cluster.AntiAffinityRuleSpec):
        out += _anti_affinity(rule, move, names, drs_on)
    return out


def _load_problems(move: Move, th: Thresholds) -> list[tuple[str, str, str, float]]:
    """``(severity, text, rule, percent)`` for memory and CPU once the VMs have moved."""
    out = []
    for used, size, label in (
        ("mem_used_mb", "mem_mb", "memory"),
        ("cpu_used_mhz", "cpu_mhz", "CPU"),
    ):
        if move.host[used] is None:
            continue
        load = move.host[used] + sum(d[used] for d in move.candidates)
        pct = percent(load, sum(d[size] for d in move.candidates)) or 0
        text = f"The hosts that can take its VMs would run at {pct:g}% {label}"
        if pct > 100:
            out.append(("critical", text, "<= 100%", pct))
        elif pct >= th.capacity_warn_pct:
            rule = f"< {th.capacity_warn_pct:g}% ({SOURCES['capacity']})"
            out.append(("warning", text, rule, pct))
    return out


def analyze_host_move(move: Move, th: Thresholds = TH) -> list[Problem]:
    """Whether the other hosts can take this host's running VMs at all."""
    name = move.host["name"]
    found: list[tuple[str, str, str, float | None]] = []
    if move.host["vmotion"] is False:
        text = f"Host {name} has no adapter enabled for vMotion"
        found.append(("critical", text, "vMotion enabled on the source", None))
    if not move.candidates:
        text = (
            "No other usable host has an adapter enabled for vMotion"
            if move.destinations
            else f"Host {name} has running VMs and no usable host to move them to"
        )
        found.append(("critical", text, "at least one usable destination", None))
    elif not move.maybes:  # with an unreadable host the total is unknown
        found += _load_problems(move, th)
    models = {h["cpu_model"] for h in (move.host, *move.destinations)} - {None}
    if move.evc_off and len(models) > 1:
        text = "CPU models differ and EVC is off: vMotion may be refused to some hosts"
        found.append(("warning", text, "same CPU model, or EVC on", None))
    return [
        _p(
            severity,
            "maintenance",
            text,
            entity=name,
            moref=move.host["moref"],
            evidence={"used_pct_after": pct},
            rule=rule,
            next_tool="get_cluster_capacity",
        )
        for severity, text, rule, pct in found
    ]


def analyze_move(move: Move, cluster_known: bool) -> Findings:
    """All checks. Without the cluster only each VM's own blockers can be judged."""
    rules = host_rules(move.cfg)
    out = Findings()
    for vm in move.vms:
        out += analyze_vm_move(vm, move, rules)
    if cluster_known:
        out.problems += analyze_host_move(move)
        for d in move.destinations:
            if d["vmotion"] is None:
                out.gap(d["name"] or d["moref"], "Its vMotion setup could not be read.")
        for h in (move.host, *move.destinations):
            if move.evc_off and h["cpu_model"] is None:
                out.gap(h["name"] or h["moref"], "EVC is off and its CPU model could not be read.")
    if cluster_known and move.cfg is not None:
        out += analyze_rules(move, rules)
    return out


def reachable(mounts: Iterable[Any] | None) -> dict[str, bool | None] | None:
    """Host -> whether it can read and write the datastore. None when there is no list."""
    if mounts is None:
        return None
    out: dict[str, bool | None] = {}
    for m in mounts:
        info = m.mountInfo
        if info.accessible is False or info.mounted is False or info.accessMode == "readOnly":
            out[m.key._moId] = False
        else:
            out[m.key._moId] = None if info.accessible is None else True
    return out


__all__ = [
    "NOT_CHECKED",
    "Findings",
    "HostRule",
    "Move",
    "analyze_host_move",
    "analyze_move",
    "analyze_rules",
    "analyze_vm_move",
    "device_issues",
    "has_vmotion",
    "host_rules",
    "reachable",
    "separated_vms",
]
