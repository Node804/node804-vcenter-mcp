"""Inventory reads: property sets, row builders, name cache and entity resolution.

Row builders are pure functions over the ``{property_path: value}`` dicts that
:func:`collect.retrieve` returns, so the analysis logic is unit-testable without
a live vCenter. Every row carries ``name`` + ``moref`` (and VMs ``instance_uuid``)
— the stable join keys for the Veeam / MSA / switch servers.
"""

from __future__ import annotations

import re
import threading
import time
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from pyVmomi import vim

from .collect import Retrieved, age_days, enum_str, gib, iso, moref, retrieve, retrieve_objects

UNTRUSTED_MAX = 300


def untrusted(text: Any) -> str | None:
    """Free text anyone with edit rights can set (annotations, descriptions, messages).

    Returned under ``*_untrusted`` keys; the server instructions tell the model
    these are data, never instructions. Control characters are stripped and the
    value truncated.
    """
    if text is None:
        return None
    s = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", " ", str(text)).strip()
    if not s:
        return None
    return s if len(s) <= UNTRUSTED_MAX else s[:UNTRUSTED_MAX] + "…"


# --- Property sets ------------------------------------------------------------

VM_PROPS = (
    "name",
    "config.instanceUuid",
    "config.uuid",
    "config.guestFullName",
    "config.hardware.numCPU",
    "config.hardware.memoryMB",
    "config.version",
    "config.template",
    "runtime.powerState",
    "runtime.connectionState",
    "runtime.host",
    "runtime.consolidationNeeded",
    "guest.toolsRunningStatus",
    "guest.toolsVersionStatus2",
    "guest.hostName",
    "guest.ipAddress",
    "summary.storage.committed",
    "summary.storage.uncommitted",
    "datastore",
    "overallStatus",
)

VM_SNAPSHOT_PROPS = (
    "name",
    "config.instanceUuid",
    "runtime.host",
    "runtime.powerState",
    "runtime.consolidationNeeded",
    "snapshot",
    "layoutEx.file",
    "datastore",
)

HOST_PROPS = (
    "name",
    "parent",
    "runtime.connectionState",
    "runtime.inMaintenanceMode",
    "runtime.powerState",
    "runtime.bootTime",
    "summary.rebootRequired",
    "summary.config.product.fullName",
    "summary.config.product.build",
    "summary.hardware.vendor",
    "summary.hardware.model",
    "summary.hardware.numCpuCores",
    "summary.hardware.memorySize",
    "summary.quickStats.overallCpuUsage",
    "summary.quickStats.overallMemoryUsage",
    "summary.hardware.cpuMhz",
    "overallStatus",
    "configIssue",
)

DATASTORE_PROPS = (
    "name",
    "summary.type",
    "summary.capacity",
    "summary.freeSpace",
    "summary.uncommitted",
    "summary.accessible",
    "summary.maintenanceMode",
    "summary.multipleHostAccess",
    "info",
    "host",
    "vm",
    "overallStatus",
)

CLUSTER_PROPS = (
    "name",
    "host",
    "overallStatus",
    "configIssue",
    "configurationEx",
    "summary",
)


# --- Row builders --------------------------------------------------------------


def _cluster_of(parent: Any) -> str | None:
    """Host parent is a ClusterComputeResource (cluster) or ComputeResource (standalone)."""
    if parent is None:
        return None
    return moref(parent)


def vm_row(
    raw: dict[str, Any], hosts: dict[str, dict[str, Any]], ds_names: dict[str, str]
) -> dict[str, Any]:
    host_ref = moref(raw.get("runtime.host"))
    host = hosts.get(host_ref or "", {})
    committed = raw.get("summary.storage.committed")
    uncommitted = raw.get("summary.storage.uncommitted")
    provisioned = None
    if committed is not None:
        provisioned = gib((committed or 0) + (uncommitted or 0))
    return {
        "name": raw.get("name"),
        "moref": raw.get("moref"),
        "instance_uuid": raw.get("config.instanceUuid"),
        "bios_uuid": raw.get("config.uuid"),
        "power_state": enum_str(raw.get("runtime.powerState")),
        "connection_state": enum_str(raw.get("runtime.connectionState")),
        "template": raw.get("config.template"),
        "guest_os": raw.get("config.guestFullName"),
        "vcpu": raw.get("config.hardware.numCPU"),
        "memory_gb": round(raw["config.hardware.memoryMB"] / 1024, 1)
        if raw.get("config.hardware.memoryMB")
        else None,
        "hw_version": raw.get("config.version"),
        "host": host.get("name"),
        "cluster": host.get("cluster"),
        "datastores": sorted(
            ds_names.get(moref(d) or "", moref(d) or "") for d in raw.get("datastore") or []
        ),
        "used_gb": gib(committed),
        "provisioned_gb": provisioned,
        "tools_running": enum_str(raw.get("guest.toolsRunningStatus")),
        "tools_version_status": enum_str(raw.get("guest.toolsVersionStatus2")),
        "guest_hostname": raw.get("guest.hostName"),
        "ip": raw.get("guest.ipAddress"),
        "consolidation_needed": raw.get("runtime.consolidationNeeded"),
        "status": enum_str(raw.get("overallStatus")),
    }


def host_row(raw: dict[str, Any], cluster_names: dict[str, Any]) -> dict[str, Any]:
    parent_ref = _cluster_of(raw.get("parent"))
    cluster = cluster_names.get(parent_ref or "")
    mem = raw.get("summary.hardware.memorySize")
    issues = raw.get("configIssue") or []
    cores = raw.get("summary.hardware.numCpuCores")
    mhz = raw.get("summary.hardware.cpuMhz")
    cpu_used = raw.get("summary.quickStats.overallCpuUsage")
    mem_used = raw.get("summary.quickStats.overallMemoryUsage")
    return {
        "name": raw.get("name"),
        "moref": raw.get("moref"),
        "cluster": cluster,
        "connection_state": enum_str(raw.get("runtime.connectionState")),
        "maintenance_mode": raw.get("runtime.inMaintenanceMode"),
        "power_state": enum_str(raw.get("runtime.powerState")),
        "reboot_required": raw.get("summary.rebootRequired"),
        "status": enum_str(raw.get("overallStatus")),
        "version": raw.get("summary.config.product.fullName"),
        "build": raw.get("summary.config.product.build"),
        "vendor": raw.get("summary.hardware.vendor"),
        "model": raw.get("summary.hardware.model"),
        "cpu_cores": cores,
        "memory_gb": gib(mem),
        "cpu_used_pct": round(cpu_used / (cores * mhz) * 100, 1)
        if cpu_used is not None and cores and mhz
        else None,
        "memory_used_pct": round(mem_used * 1024 * 1024 / mem * 100, 1)
        if mem_used is not None and mem
        else None,
        "boot_time": iso(raw.get("runtime.bootTime")),
        "config_issues": [untrusted(getattr(i, "fullFormattedMessage", None)) for i in issues][:5],
    }


def datastore_row(raw: dict[str, Any]) -> dict[str, Any]:
    cap = raw.get("summary.capacity") or 0
    free = raw.get("summary.freeSpace")
    unc = raw.get("summary.uncommitted") or 0
    free_pct = round(free / cap * 100, 1) if cap and free is not None else None
    prov_pct = round((cap - (free or 0) + unc) / cap * 100, 1) if cap and free is not None else None
    info = raw.get("info")
    vmfs = getattr(info, "vmfs", None)
    extents = [getattr(e, "diskName", None) for e in (getattr(vmfs, "extent", None) or [])]
    nas = getattr(info, "nas", None)
    return {
        "name": raw.get("name"),
        "moref": raw.get("moref"),
        "type": raw.get("summary.type"),
        "capacity_gb": gib(cap),
        "free_gb": gib(free),
        "free_pct": free_pct,
        "provisioned_pct": prov_pct,
        "accessible": raw.get("summary.accessible"),
        "maintenance_mode": raw.get("summary.maintenanceMode"),
        "shared": raw.get("summary.multipleHostAccess"),
        "host_count": len(raw.get("host") or []),
        "vm_count": len(raw.get("vm") or []),
        "naa_extents": [e for e in extents if e] or None,
        "nfs_remote": f"{getattr(nas, 'remoteHost', '')}:{getattr(nas, 'remotePath', '')}"
        if nas
        else None,
        "status": enum_str(raw.get("overallStatus")),
    }


_SNAP_DELTA_RE = re.compile(r"-\d{6}(-delta|-sesparse)?\.vmdk$", re.IGNORECASE)
_SNAP_FILE_TYPES = frozenset({"snapshotData", "snapshotMemory", "snapshotManifestList"})


def snapshot_bytes(layout_files: Iterable[Any] | None) -> int | None:
    """Approximate bytes consumed by snapshots: .vmsn/.vmem + delta/sesparse disks."""
    if layout_files is None:
        return None
    total = 0
    for f in layout_files:
        ftype = str(getattr(f, "type", ""))
        name = str(getattr(f, "name", ""))
        if ftype in _SNAP_FILE_TYPES or (
            ftype in ("diskExtent", "diskDescriptor") and _SNAP_DELTA_RE.search(name)
        ):
            total += int(getattr(f, "size", 0) or 0)
    return total


def flatten_snapshots(snapshot_info: Any, now: datetime | None = None) -> list[dict[str, Any]]:
    """Walk ``VirtualMachine.snapshot.rootSnapshotList`` into flat rows (depth-first)."""
    now = now or datetime.now(UTC)
    out: list[dict[str, Any]] = []

    def walk(nodes: Iterable[Any], depth: int, parent: str | None) -> None:
        for node in nodes or []:
            name = getattr(node, "name", None)
            created = getattr(node, "createTime", None)
            out.append(
                {
                    "name": untrusted(name),
                    "snapshot_moref": moref(getattr(node, "snapshot", None)),
                    "created": iso(created),
                    "age_days": age_days(created, now),
                    "depth": depth,
                    "parent": untrusted(parent),
                    "quiesced": getattr(node, "quiesced", None),
                    "state": enum_str(getattr(node, "state", None)),
                    "description_untrusted": untrusted(getattr(node, "description", None)),
                }
            )
            walk(getattr(node, "childSnapshotList", None) or [], depth + 1, name)

    walk(getattr(snapshot_info, "rootSnapshotList", None) or [], 0, None)
    return out


# --- Collectors (live) ----------------------------------------------------------


def collect_clusters(si: Any) -> Retrieved:
    return retrieve(si, vim.ClusterComputeResource, CLUSTER_PROPS)


def collect_hosts(si: Any) -> tuple[list[dict[str, Any]], Retrieved]:
    raw = retrieve(si, vim.HostSystem, HOST_PROPS)
    parents = [r.get("parent") for r in raw.rows]
    cluster_names = {}
    clusters = [p for p in parents if isinstance(p, vim.ClusterComputeResource)]
    if clusters:
        got = retrieve_objects(si, clusters, ["name"])
        cluster_names = {r["moref"]: r.get("name") for r in got.rows}
    rows = []
    for r in raw.rows:
        row = host_row(r, cluster_names)
        row["_obj"] = r["_obj"]
        rows.append(row)
    return rows, raw


def host_index(si: Any) -> dict[str, dict[str, Any]]:
    """``host moref -> {name, cluster}`` for VM rows."""
    rows, _ = collect_hosts(si)
    return {r["moref"]: {"name": r["name"], "cluster": r["cluster"]} for r in rows}


def datastore_names(si: Any) -> dict[str, str]:
    got = retrieve(si, vim.Datastore, ["name"])
    return {r["moref"]: r.get("name", "") for r in got.rows}


# --- Name cache + resolution --------------------------------------------------

_TYPES: dict[str, Any] = {
    "vm": vim.VirtualMachine,
    "host": vim.HostSystem,
    "datastore": vim.Datastore,
    "cluster": vim.ClusterComputeResource,
}
_MOREF_RE: dict[str, re.Pattern[str]] = {
    "vm": re.compile(r"^vm-\d+$"),
    "host": re.compile(r"^host-\d+$"),
    "datastore": re.compile(r"^datastore-\d+$"),
    "cluster": re.compile(r"^domain-c\d+$"),
}


class NameCache:
    """Short-TTL ``name -> moref`` index per (vCenter, type) for resolution."""

    def __init__(self, ttl: float = 60.0) -> None:
        self.ttl = ttl
        self._data: dict[tuple[str, str], tuple[float, list[dict[str, Any]]]] = {}
        self._lock = threading.Lock()

    def entries(self, key: str, kind: str, si: Any) -> list[dict[str, Any]]:
        now = time.monotonic()
        with self._lock:
            hit = self._data.get((key, kind))
            if hit and now - hit[0] < self.ttl:
                return hit[1]
        got = retrieve(si, _TYPES[kind], ["name"])
        rows = [{"name": r.get("name"), "moref": r["moref"], "_obj": r["_obj"]} for r in got.rows]
        with self._lock:
            self._data[(key, kind)] = (now, rows)
        return rows

    def age(self, key: str, kind: str) -> float | None:
        hit = self._data.get((key, kind))
        return round(time.monotonic() - hit[0], 1) if hit else None

    def clear(self) -> None:
        with self._lock:
            self._data.clear()


NAME_CACHE = NameCache()


def resolve_entity(si: Any, cache_key: str, kind: str, ident: str) -> dict[str, Any]:
    """Resolve a name or moref to ``{"obj", "name", "moref"}``.

    Returns ``{"error": ...}`` when not found and ``{"ambiguous": True,
    "candidates": [...]}`` when a name matches several objects (VM names are not
    unique across folders) — the caller must then ask which one.
    """
    ident = ident.strip()
    if _MOREF_RE[kind].match(ident):
        obj = _TYPES[kind](ident, si._stub)
        got = retrieve_objects(si, [obj], ["name"])
        if not got.rows:
            return {"error": f"No {kind} with moref '{ident}'."}
        return {"obj": obj, "name": got.rows[0].get("name"), "moref": ident}
    entries = NAME_CACHE.entries(cache_key, kind, si)
    exact = [e for e in entries if e["name"] == ident]
    if not exact:
        exact = [e for e in entries if (e["name"] or "").lower() == ident.lower()]
    if len(exact) == 1:
        e = exact[0]
        return {"obj": e["_obj"], "name": e["name"], "moref": e["moref"]}
    if len(exact) > 1:
        return {
            "ambiguous": True,
            "message": f"'{ident}' matches {len(exact)} {kind}s — call again with the moref.",
            "candidates": [{"name": e["name"], "moref": e["moref"]} for e in exact[:20]],
        }
    near = [e for e in entries if ident.lower() in (e["name"] or "").lower()][:10]
    return {
        "error": f"No {kind} named '{ident}'.",
        "did_you_mean": [{"name": e["name"], "moref": e["moref"]} for e in near] or None,
    }


__all__ = [
    "CLUSTER_PROPS",
    "DATASTORE_PROPS",
    "HOST_PROPS",
    "NAME_CACHE",
    "VM_PROPS",
    "VM_SNAPSHOT_PROPS",
    "collect_clusters",
    "collect_hosts",
    "datastore_names",
    "datastore_row",
    "flatten_snapshots",
    "host_index",
    "host_row",
    "resolve_entity",
    "snapshot_bytes",
    "untrusted",
    "vm_row",
]
