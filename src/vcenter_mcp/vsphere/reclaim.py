"""Reclaimable capacity for ``find_reclaimable_capacity``. Candidates, not decisions."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from ..thresholds import SOURCES, TH, Thresholds
from .audit import Audit, Rule, Rules
from .collect import enum_str, gib
from .inventory import flatten_snapshots, snapshot_bytes
from .performance import VM_METRICS, Interval, Plan, Sampled

RECLAIM_VM_PROPS = (
    "name",
    "config.template",
    "config.hardware.numCPU",
    "config.hardware.memoryMB",
    "runtime.powerState",
    "runtime.host",
    "snapshot",
    "layoutEx.file",
    "summary.storage.committed",
    "summary.storage.unshared",
)
RECLAIM_DATASTORE_PROPS = ("name", "host", "vm", "summary.capacity", "summary.freeSpace")

NOT_CHECKED = (
    "orphaned VMDKs and files no VM owns (needs datastore browsing)",
    "space freed inside guests but not returned to the datastore (UNMAP)",
    "how long a VM has been off (query_events), and whether anyone still needs it",
    "files on a datastore with no VMs: ISOs, backups, content libraries, HA heartbeats",
    "peaks shorter than one history sample, and load outside the window",
)

SIZING_METRICS = tuple(m for m in VM_METRICS if m.key in ("cpu_usage_pct", "mem_usage_pct"))
MIN_COVERAGE = 0.5
"""Share of the window that must have samples before a VM's size is judged."""


def reclaim_rules(th: Thresholds = TH) -> Rules:
    source = SOURCES["rightsizing"]
    return {
        "old_snapshot": Rule(
            "warning", f"snapshots under {th.snapshot_warn_days:g} days ({SOURCES['snapshot_age']})"
        ),
        "powered_off": Rule("info", "powered-off VMs still use storage"),
        "suspended": Rule("info", "suspended VMs still use storage"),
        "empty_datastore": Rule("info", "a datastore holds at least one VM"),
        "oversized_cpu": Rule(
            "info", f"peak CPU use >= {th.rightsize_cpu_peak_pct:g}% of its vCPUs ({source})"
        ),
        "oversized_memory": Rule(
            "info",
            f"peak active memory >= {th.rightsize_memory_peak_pct:g}% of its size ({source}). "
            "Active memory leaves out guest cache: check inside the guest first",
        ),
    }


def _name(row: dict[str, Any]) -> Any:
    return row.get("name") or row["moref"]


def _check_off(vm: dict[str, Any], power: str, audit: Audit) -> float:
    """Space that deleting the VM would free; disks shared with other VMs are left out."""
    size = vm.get("summary.storage.unshared")
    size = vm.get("summary.storage.committed") if size is None else size
    if size is None:
        audit.gap(_name(vm), "Its storage use could not be read.")
    check = "powered_off" if power == "poweredOff" else "suspended"
    audit.add(check, vm, None, reclaimable_gb=gib(size))
    return float(size or 0)


def _check_snapshots(vm: dict[str, Any], audit: Audit, th: Thresholds) -> float:
    ages = [s["age_days"] for s in flatten_snapshots(vm.get("snapshot")) if s["age_days"]]
    if not ages or max(ages) < th.snapshot_warn_days:
        return 0
    size = snapshot_bytes(vm.get("layoutEx.file"))
    if size is None:
        audit.gap(_name(vm), "The size of its snapshots could not be read.")
    detail = f"{len(ages)} snapshot(s), oldest {max(ages):g} days"
    audit.add("old_snapshot", vm, detail, reclaimable_gb=gib(size))
    return float(size or 0)


def analyze_storage(
    vms: Iterable[dict[str, Any]], audit: Audit, th: Thresholds = TH
) -> tuple[list[dict[str, Any]], float]:
    """Check each VM's storage. Returns the running VMs and the bytes found.

    A powered-off VM's snapshots are part of its own size, so they are not counted again.
    """
    running, total = [], 0.0
    for vm in vms:
        power = enum_str(vm.get("runtime.powerState"))
        if power is None:
            audit.gap(_name(vm), "Its power state could not be read.")
        elif power != "poweredOn":
            total += _check_off(vm, power, audit)
        else:
            running.append(vm)
            total += _check_snapshots(vm, audit, th)
    return running, total


def analyze_datastores(datastores: Iterable[dict[str, Any]], audit: Audit) -> None:
    for ds in datastores:
        if ds.get("vm") is None:
            audit.gap(_name(ds), "Its list of VMs could not be read.")
        elif not ds["vm"]:
            size, free = gib(ds.get("summary.capacity")), gib(ds.get("summary.freeSpace"))
            audit.add("empty_datastore", ds, None, capacity_gb=size, free_gb=free)


def analyze_sizing(
    vms: Iterable[dict[str, Any]],
    sampled: dict[str, Sampled],
    plan: Plan,
    interval: Interval,
    seconds: float,
    audit: Audit,
    th: Thresholds = TH,
) -> int:
    """Flag VMs whose highest sample stays under the threshold. Returns how many were judged."""
    judged = 0
    asked = {m.key for m in plan.ids.values()}
    for vm in vms:
        metrics = sampled[vm["moref"]].metrics if vm["moref"] in sampled else {}
        enough = {
            k
            for k in asked
            if k in metrics and metrics[k]["samples"] * interval.seconds >= seconds * MIN_COVERAGE
        }
        cpus, memory = vm.get("config.hardware.numCPU"), vm.get("config.hardware.memoryMB")
        if enough != asked or cpus is None or memory is None:
            audit.gap(_name(vm), "Too little history (new, or often off), or its size is unknown.")
            continue
        judged += 1
        for key, check, limit, big, size in (
            ("cpu_usage_pct", "oversized_cpu", th.rightsize_cpu_peak_pct, cpus > 1, {"vcpu": cpus}),
            (
                "mem_usage_pct",
                "oversized_memory",
                th.rightsize_memory_peak_pct,
                memory > 2048,
                {"memory_gb": round(memory / 1024, 1)},
            ),
        ):
            if big and key in metrics and metrics[key]["max"] < limit:
                peak, avg = metrics[key]["max"], metrics[key]["avg"]
                audit.add(check, vm, None, peak_pct=peak, avg_pct=avg, **size)
    return judged


__all__ = [
    "NOT_CHECKED",
    "RECLAIM_DATASTORE_PROPS",
    "RECLAIM_VM_PROPS",
    "SIZING_METRICS",
    "analyze_datastores",
    "analyze_sizing",
    "analyze_storage",
    "reclaim_rules",
]
