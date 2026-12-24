"""Snapshot inventory, with the Veeam-specific signals from the research.

Problem #1 in a Veeam shop: snapshots that don't go away and VMs left needing
consolidation, typically because a HotAdd proxy still holds the VM's disk
(Veeam KB1775, Broadcom KB 321365). So the audit reports, per VM:

* every snapshot with age, depth, quiesced flag, and whether its name looks
  like a backup tool's ("VEEAM BACKUP TEMPORARY SNAPSHOT", etc.),
* approximate snapshot bytes from ``layoutEx`` (vmsn/vmem + delta disks),
* ``consolidation_needed``,

and, separately, VMs that have disks attached from *another* VM's folder —
the signature of a HotAdd proxy that still holds a foreign VMDK.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

from pyVmomi import vim

from .collect import Retrieved, gib, moref, retrieve
from .inventory import VM_SNAPSHOT_PROPS, flatten_snapshots, host_index, snapshot_bytes

BACKUP_SNAPSHOT_RE = re.compile(
    r"veeam|backup|vdp|commvault|cohesity|rubrik|nakivo|arcserve|unitrends|_snap_|vss",
    re.IGNORECASE,
)

_DS_PATH_RE = re.compile(r"^\[(?P<ds>[^\]]+)\]\s*(?P<path>.*)$")


def _folder(path: str | None) -> tuple[str, str] | None:
    """``"[ds1] vmA/vmA.vmdk"`` -> ``("ds1", "vmA")``."""
    if not path:
        return None
    m = _DS_PATH_RE.match(path)
    if not m:
        return None
    rel = m.group("path")
    return m.group("ds"), rel.rsplit("/", 1)[0] if "/" in rel else ""


def snapshot_rows(
    raw: Retrieved, hosts: dict[str, dict[str, Any]], now: datetime | None = None
) -> list[dict[str, Any]]:
    """VMs that have snapshots or need consolidation (others omitted)."""
    now = now or datetime.now(UTC)
    out = []
    for r in raw.rows:
        snaps = flatten_snapshots(r.get("snapshot"), now) if r.get("snapshot") else []
        needs = bool(r.get("runtime.consolidationNeeded"))
        if not snaps and not needs:
            continue
        for s in snaps:
            s["backup_tool_name"] = bool(
                BACKUP_SNAPSHOT_RE.search(
                    f"{s.get('name') or ''} {s.get('description_untrusted') or ''}"
                )
            )
        host = hosts.get(moref(r.get("runtime.host")) or "", {})
        size = snapshot_bytes(r.get("layoutEx.file"))
        out.append(
            {
                "name": r.get("name"),
                "moref": r.get("moref"),
                "instance_uuid": r.get("config.instanceUuid"),
                "host": host.get("name"),
                "cluster": host.get("cluster"),
                "power_state": str(r.get("runtime.powerState") or "") or None,
                "consolidation_needed": needs,
                "snapshot_count": len(snaps),
                "oldest_days": max((s.get("age_days") or 0 for s in snaps), default=None),
                "max_depth": max((s["depth"] for s in snaps), default=None),
                "snapshot_gb": gib(size) if size is not None else None,
                "snapshots": snaps,
            }
        )
    out.sort(key=_audit_sort_key)
    return out


def _audit_sort_key(v: dict[str, Any]) -> tuple[bool, float]:
    oldest = v.get("oldest_days")
    return (
        not v.get("consolidation_needed"),
        -float(oldest) if isinstance(oldest, (int, float)) else 0.0,
    )


def collect_snapshots(si: Any) -> tuple[list[dict[str, Any]], Retrieved]:
    raw = retrieve(si, vim.VirtualMachine, VM_SNAPSHOT_PROPS)
    return snapshot_rows(raw, host_index(si)), raw


def foreign_disk_rows(raw: Retrieved) -> list[dict[str, Any]]:
    """VMs with a disk whose files live in a different VM folder (possible HotAdd proxy hold)."""
    out = []
    for r in raw.rows:
        own = _folder(r.get("config.files.vmPathName"))
        if own is None:
            continue
        foreign = []
        for dev in r.get("config.hardware.device") or []:
            if not isinstance(dev, vim.vm.device.VirtualDisk):
                continue
            path = getattr(getattr(dev, "backing", None), "fileName", None)
            loc = _folder(path)
            if loc is not None and loc[1] and loc[1] != own[1]:
                foreign.append(
                    {
                        "label": getattr(getattr(dev, "deviceInfo", None), "label", None),
                        "file": path,
                    }
                )
        if foreign:
            out.append(
                {"name": r.get("name"), "moref": r.get("moref"), "foreign_disks": foreign[:10]}
            )
    return out


def collect_foreign_disks(si: Any) -> tuple[list[dict[str, Any]], Retrieved]:
    raw = retrieve(
        si, vim.VirtualMachine, ["name", "config.files.vmPathName", "config.hardware.device"]
    )
    return foreign_disk_rows(raw), raw


__all__ = [
    "BACKUP_SNAPSHOT_RE",
    "collect_foreign_disks",
    "collect_snapshots",
    "foreign_disk_rows",
    "snapshot_rows",
]
