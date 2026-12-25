"""Cluster rows, and capacity with hosts failed.

The analyzers take plain dicts, so the rules are testable without a vCenter. A value
that could not be read stays ``None`` and leads to an unknown verdict.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from pyVmomi import vim

from ..thresholds import SOURCES, TH, Thresholds
from .collect import enum_str, gib
from .health import Problem, _p
from .inventory import untrusted

CAPACITY_HOST_PROPS = (
    "name",
    "parent",
    "runtime.connectionState",
    "runtime.inMaintenanceMode",
    "summary.hardware.numCpuCores",
    "summary.hardware.cpuMhz",
    "summary.hardware.cpuModel",
    "summary.hardware.memorySize",
    "summary.quickStats.overallCpuUsage",
    "summary.quickStats.overallMemoryUsage",
    "vm",
)
MAINTENANCE_HOST_PROPS = (
    *CAPACITY_HOST_PROPS,
    "network",
    "config.virtualNicManagerInfo.netConfig",
)
CAPACITY_VM_PROPS = (
    "name",
    "runtime.powerState",
    "runtime.host",
    "config.hardware.numCPU",
    "config.hardware.memoryMB",
    "config.memoryAllocation.reservation",
)
MAINTENANCE_VM_PROPS = (
    "name",
    "runtime.powerState",
    "runtime.connectionState",
    "runtime.toolsInstallerMounted",
    "config.hardware.memoryMB",
    "config.hardware.device",
    "datastore",
    "network",
)


# --- Clusters -----------------------------------------------------------------


def _admission_policy(policy: Any) -> dict[str, Any] | None:
    if policy is None:
        return None
    if isinstance(policy, vim.cluster.FailoverResourcesAdmissionControlPolicy):
        return {
            "type": "percentage",
            "cpu_reserved_pct": policy.cpuFailoverResourcesPercent,
            "memory_reserved_pct": policy.memoryFailoverResourcesPercent,
            "host_failures": policy.failoverLevel,
        }
    if isinstance(policy, vim.cluster.FailoverHostAdmissionControlPolicy):
        return {"type": "dedicated_hosts", "hosts": len(policy.failoverHosts or [])}
    return {"type": "slots", "host_failures": getattr(policy, "failoverLevel", None)}


def cluster_row(raw: dict[str, Any]) -> dict[str, Any]:
    cfg = raw.get("configurationEx")
    das, drs = getattr(cfg, "dasConfig", None), getattr(cfg, "drsConfig", None)
    summary = raw.get("summary")
    cpu = getattr(summary, "totalCpu", None)
    return {
        "name": raw.get("name"),
        "moref": raw.get("moref"),
        "status": enum_str(raw.get("overallStatus")),
        "hosts": getattr(summary, "numHosts", None),
        "effective_hosts": getattr(summary, "numEffectiveHosts", None),
        "cpu_ghz": round(cpu / 1000, 1) if cpu is not None else None,
        "memory_gb": gib(getattr(summary, "totalMemory", None)),
        "ha_enabled": getattr(das, "enabled", None),
        "admission_control": getattr(das, "admissionControlEnabled", None),
        "admission_control_policy": _admission_policy(getattr(das, "admissionControlPolicy", None)),
        "failover_level_now": getattr(summary, "currentFailoverLevel", None),
        "drs_enabled": getattr(drs, "enabled", None),
        "drs_automation": enum_str(getattr(drs, "defaultVmBehavior", None)),
        "evc_mode": getattr(summary, "currentEVCModeKey", None),
        "vsan_enabled": getattr(getattr(cfg, "vsanConfigInfo", None), "enabled", None),
        "config_issues": [
            untrusted(getattr(i, "fullFormattedMessage", None))
            for i in (raw.get("configIssue") or [])
        ][:5],
    }


# --- Capacity -----------------------------------------------------------------


def capacity_host(raw: dict[str, Any]) -> dict[str, Any]:
    cores, mhz = raw.get("summary.hardware.numCpuCores"), raw.get("summary.hardware.cpuMhz")
    memory = raw.get("summary.hardware.memorySize")
    used = raw.get("summary.quickStats.overallMemoryUsage")
    return {
        "name": raw.get("name"),
        "moref": raw["moref"],
        "state": enum_str(raw.get("runtime.connectionState")),
        "maintenance": raw.get("runtime.inMaintenanceMode"),
        "cores": cores,
        "cpu_model": raw.get("summary.hardware.cpuModel"),
        "cpu_mhz": cores * mhz if cores and mhz else None,
        "cpu_used_mhz": raw.get("summary.quickStats.overallCpuUsage"),
        "mem_mb": memory / 1024**2 if memory else None,
        "mem_used_mb": used,
    }


_NEEDED = ("cpu_mhz", "cpu_used_mhz", "mem_mb", "mem_used_mb")


def split_hosts(
    hosts: Iterable[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """``(usable, excluded, unknown)``. Unknown hosts make any capacity figure unsafe."""
    usable, excluded, unknown = [], [], []
    for h in hosts:
        where = {"item": h["name"] or h["moref"], "moref": h["moref"]}
        if h["state"] != "connected":
            reason = f"Host is {h['state'] or 'in unknown state'}; its load is unknown."
            unknown.append({**where, "reason": reason})
        elif h["maintenance"] is None:
            unknown.append({**where, "reason": "Maintenance state could not be read."})
        elif h["maintenance"]:
            excluded.append({"name": h["name"], "moref": h["moref"], "reason": "maintenance mode"})
        elif any(h[k] is None for k in _NEEDED):
            unknown.append({**where, "reason": "Host size or current usage could not be read."})
        else:
            usable.append(h)
    return usable, excluded, unknown


def percent(part: float | None, whole: float) -> float | None:
    return round(part / whole * 100, 1) if whole and part is not None else None


def hidden_hosts(raw: dict[str, Any]) -> int | None:
    """Members vCenter counts but does not list to this account; None without a count."""
    total = getattr(raw.get("summary"), "numHosts", None)
    return None if total is None else int(total) - len(raw.get("host") or [])


OFF = ("poweredOff", "suspended")


def _total(vms: list[dict[str, Any]], key: str) -> float | None:
    """Sum over running VMs; None if any running VM's value is unknown."""
    values = [v[key] if v["power_state"] else None for v in vms if v["power_state"] not in OFF]
    return None if None in values else sum(v for v in values if v is not None)


def capacity_level(
    hosts: list[dict[str, Any]], vms: list[dict[str, Any]], failed: int
) -> dict[str, Any]:
    """Load on what remains after the ``failed`` largest hosts are lost.

    The largest hosts are picked separately for CPU and memory, which is the worst
    case. The load is that of all usable hosts, because HA restarts their VMs.
    """
    left = max(0, len(hosts) - failed)
    cpu = sum(sorted(h["cpu_mhz"] for h in hosts)[:left])
    mem = sum(sorted(h["mem_mb"] for h in hosts)[:left])
    cores = sum(sorted(h["cores"] for h in hosts)[:left])
    vcpus = _total(vms, "vcpu")
    return {
        "hosts": left,
        "cpu_ghz": round(cpu / 1000, 1),
        "cpu_used_pct": percent(sum(h["cpu_used_mhz"] for h in hosts), cpu),
        "memory_gb": round(mem / 1024, 1),
        "memory_used_pct": percent(sum(h["mem_used_mb"] for h in hosts), mem),
        "memory_configured_pct": percent(_total(vms, "memory_mb"), mem),
        "memory_reserved_pct": percent(_total(vms, "memory_reserved_mb"), mem),
        "vcpu_per_core": round(vcpus / cores, 1) if cores and vcpus is not None else None,
    }


def capacity_vm(raw: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": raw.get("name"),
        "moref": raw["moref"],
        "power_state": enum_str(raw.get("runtime.powerState")),
        "vcpu": raw.get("config.hardware.numCPU"),
        "memory_mb": raw.get("config.hardware.memoryMB"),
        "memory_reserved_mb": raw.get("config.memoryAllocation.reservation"),
    }


def unsized_vms(vms: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Gaps for VMs that are, or may be, running and whose size is unknown."""
    needed = ("power_state", "vcpu", "memory_mb", "memory_reserved_mb")
    return [
        {
            "item": v["name"] or v["moref"],
            "moref": v["moref"],
            "reason": "Its power state, vCPUs, memory or reservation could not be read.",
        }
        for v in vms
        if v["power_state"] not in OFF and any(v[k] is None for k in needed)
    ]


def analyze_capacity(
    level: dict[str, Any], failed: int, entity: str | None, ref: str | None, th: Thresholds = TH
) -> list[Problem]:
    after = f"with {failed} host(s) lost" if failed else "now"
    if level["hosts"] == 0:
        return [
            _p(
                "critical",
                "capacity",
                f"Cluster {entity}: no usable host is left {after}",
                entity=entity,
                moref=ref,
                rule="at least 1 usable host must remain",
                next_tool="list_hosts",
            )
        ]
    out = []
    for key, label, warn in (
        ("memory_used_pct", "memory in use", True),
        ("cpu_used_pct", "CPU in use", True),
        ("memory_reserved_pct", "reserved memory", False),
    ):
        value = level[key] or 0
        if value > 100:
            severity, limit = "critical", "> 100%"
        elif warn and value >= th.capacity_warn_pct:
            severity, limit = "warning", f">= {th.capacity_warn_pct:g}% ({SOURCES['capacity']})"
        else:
            continue
        out.append(
            _p(
                severity,
                "capacity",
                f"Cluster {entity}: {label} is {value:g}% of capacity {after}",
                entity=entity,
                moref=ref,
                evidence={key: value, "hosts_left": level["hosts"]},
                rule=limit,
                next_tool="list_hosts",
            )
        )
    return out


def verdict_for(problems: list[Problem]) -> str:
    severities = {p["severity"] for p in problems}
    if "critical" in severities:
        return "does_not_fit"
    return "tight" if "warning" in severities else "fits"


__all__ = [
    "CAPACITY_HOST_PROPS",
    "CAPACITY_VM_PROPS",
    "MAINTENANCE_HOST_PROPS",
    "MAINTENANCE_VM_PROPS",
    "analyze_capacity",
    "capacity_host",
    "capacity_level",
    "capacity_vm",
    "cluster_row",
    "hidden_hosts",
    "percent",
    "split_hosts",
    "unsized_vms",
    "verdict_for",
]
