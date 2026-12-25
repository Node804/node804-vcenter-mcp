"""Block storage paths and datastore backing: datastore -> LUN -> host paths."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterable
from typing import Any

from pyVmomi import vim

from .collect import enum_str, gib
from .health import Problem, _p

HOST_STORAGE_PROPS = (
    "name",
    "runtime.connectionState",
    "config.storageDevice.multipathInfo",
    "config.storageDevice.scsiLun",
)

USABLE_STATES = ("active", "standby")
_LUN_NUMBER = re.compile(r":L(\d+)$")
DEVICE_ID = re.compile(r"^(naa|eui|t10|mpx)\.", re.IGNORECASE)


def extents_of(info: Any) -> list[str]:
    """Device IDs behind a VMFS datastore."""
    vmfs = getattr(info, "vmfs", None)
    return [e.diskName for e in (getattr(vmfs, "extent", None) or []) if e.diskName]


def is_vmfs(info: Any) -> bool:
    return isinstance(info, vim.host.VmfsDatastoreInfo) or getattr(info, "vmfs", None) is not None


def backing_gaps(ds: dict[str, Any]) -> list[dict[str, Any]]:
    """What is missing from a datastore's own properties: hosts, devices, mount states."""
    item, info, mounts = ds.get("name") or ds["moref"], ds.get("info"), ds.get("host")
    reasons = []
    if info is None:
        reasons.append("What it is stored on could not be read.")
    elif is_vmfs(info) and not extents_of(info):
        reasons.append("It is VMFS, but vCenter lists no devices for it.")
    if mounts is None:
        reasons.append("The hosts that mount it could not be read.")
    return [{"item": item, "moref": ds["moref"], "reason": reason} for reason in reasons]


def datastores_by_device(rows: Iterable[dict[str, Any]]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = defaultdict(list)
    for r in rows:
        for device in extents_of(r.get("info")):
            out[device.lower()].append(r.get("name") or r["moref"])
    return out


def lun_rows(raw: dict[str, Any], names: dict[str, list[str]]) -> list[dict[str, Any]] | None:
    """One row per disk LUN on a host. None when the host's storage could not be read."""
    multipath = raw.get("config.storageDevice.multipathInfo")
    devices = raw.get("config.storageDevice.scsiLun")
    if multipath is None or devices is None:
        return None
    by_key = {d.key: d for d in devices}
    rows = []
    for unit in multipath.lun or []:
        device = by_key.get(unit.lun)
        if device is not None and device.lunType != "disk":
            continue
        naa = getattr(device, "canonicalName", None) or unit.id
        # ``state`` replaced the deprecated ``pathState`` in vSphere 4.
        states = [(p.name, enum_str(p.state or p.pathState) or "unknown") for p in unit.path or []]
        capacity = getattr(device, "capacity", None)
        rows.append(
            {
                "name": raw.get("name"),
                "moref": raw["moref"],
                "naa": naa,
                "datastores": names.get(str(naa).lower(), []),
                "vendor": (getattr(device, "vendor", None) or "").strip() or None,
                "model": (getattr(device, "model", None) or "").strip() or None,
                "capacity_gb": gib(capacity.block * capacity.blockSize) if capacity else None,
                "local": getattr(device, "localDisk", None),
                "policy": getattr(unit.policy, "policy", None),
                "array_type": getattr(unit.storageArrayTypePolicy, "policy", None),
                "paths": dict(Counter(s for _, s in states)),
                "usable_paths": sum(1 for _, s in states if s in USABLE_STATES),
                "dead_paths": [n for n, s in states if s == "dead"],
                "lun_numbers": sorted(
                    {int(m.group(1)) for n, _ in states if (m := _LUN_NUMBER.search(n or ""))}
                ),
            }
        )
    return rows


def analyze_paths(rows: list[dict[str, Any]]) -> list[Problem]:
    """Lost and missing redundancy. ``rows`` come from :func:`lun_rows` for any set of hosts."""
    most: dict[str, int] = defaultdict(int)
    for r in rows:
        most[r["naa"]] = max(most[r["naa"]], r["usable_paths"])
    out = []
    for r in rows:
        usable, best = r["usable_paths"], most[r["naa"]]
        label = f"{r['naa']} on host {r['name']}"
        if usable == 0:
            severity, text, rule = "critical", f"{label} has no usable path", "0 usable paths"
        elif r["dead_paths"]:
            severity, rule = "warning", "any path in state 'dead'"
            text = f"{label} has {len(r['dead_paths'])} dead path(s), {usable} usable"
        elif r["local"] is True:
            continue  # one path to a local disk is normal
        elif usable == 1:
            severity, rule = "warning", "a shared LUN needs at least 2 usable paths"
            text = f"{label} has only one usable path"
        elif usable < best:
            # A path lost before a reboot is absent, not dead: only a comparison shows it.
            severity, rule = "warning", "same path count on every host"
            text = f"{label} has {usable} usable paths, fewer than the {best} on another host"
        else:
            continue
        out.append(
            _p(
                severity,
                "storage_paths",
                text,
                entity=r["name"],
                moref=r["moref"],
                evidence={
                    "host": r["name"],
                    "naa": r["naa"],
                    "datastores": r["datastores"] or None,
                    "paths": r["paths"],
                    "dead_paths": r["dead_paths"][:8] or None,
                },
                rule=rule,
                next_tool="get_datastore_backing" if r["datastores"] else "get_host_details",
            )
        )
    return out


def device_ids(raw: dict[str, Any]) -> set[str]:
    """Every storage device a host lists, with or without path details."""
    devices = raw.get("config.storageDevice.scsiLun") or []
    return {str(d.canonicalName).lower() for d in devices}


def analyze_absent(
    datastores: Iterable[dict[str, Any]],
    luns: list[dict[str, Any]],
    hosts: dict[str, dict[str, Any]],
) -> tuple[list[Problem], list[dict[str, Any]]]:
    """Devices a host needs for a mounted datastore but reports no paths for.

    ``hosts`` are the raw rows that were read. A device the host does not list at all is
    a problem. One it lists without paths is unknown: not every multipath plug-in
    reports them. Both are gaps, because the paths could not be checked.
    """
    seen = {(r["moref"], str(r["naa"]).lower()) for r in luns}
    problems, gaps = [], []
    for ds in datastores:
        name = ds.get("name") or ds["moref"]
        mounts, devices = ds.get("host"), extents_of(ds.get("info"))
        gaps += backing_gaps(ds)
        if mounts is None:
            continue
        refs = [r for m in mounts if (r := m.key._moId) in hosts]
        for ref, device in ((r, d) for r in refs for d in devices):
            if (ref, device.lower()) in seen:
                continue
            host = hosts[ref].get("name") or ref
            reason = f"No paths reported for {device}, used by its datastore {name}."
            gaps.append({"item": host, "moref": ref, "reason": reason})
            if device.lower() not in device_ids(hosts[ref]):
                problems.append(
                    _p(
                        "critical",
                        "storage_paths",
                        f"Host {host} does not see {device}, used by its datastore {name}",
                        entity=host,
                        moref=ref,
                        evidence={"host": host, "naa": device, "datastores": [name]},
                        rule="a host sees every device behind a datastore it mounts",
                        next_tool="get_datastore_backing",
                    )
                )
    return problems, gaps


def path_totals(rows: Iterable[dict[str, Any]]) -> dict[str, int]:
    total: Counter[str] = Counter()
    for r in rows:
        total.update(r["paths"])
    return dict(total)


def backing_of(info: Any, ds_type: str | None) -> dict[str, Any]:
    """What a datastore sits on. ``kind`` is "unknown" when ``info`` was not readable."""
    if info is None:
        return {"kind": "unknown"}
    nas, vmfs = getattr(info, "nas", None), getattr(info, "vmfs", None)
    if nas is not None:
        return {
            "kind": "nfs",
            "nfs": {
                "remote_host": getattr(nas, "remoteHost", None),
                "remote_hosts": list(getattr(nas, "remoteHostNames", None) or []) or None,
                "remote_path": getattr(nas, "remotePath", None),
                "version": getattr(nas, "type", None),
            },
        }
    if vmfs is not None:
        return {
            "kind": "vmfs",
            "vmfs_version": getattr(vmfs, "version", None),
            "uuid": getattr(vmfs, "uuid", None),
        }
    return {"kind": (ds_type or "other").lower()}


def mount_rows(
    mounts: Iterable[Any], names: dict[str, str], luns: dict[str, list[dict[str, Any]]]
) -> list[dict[str, Any]]:
    rows = []
    for m in mounts or []:
        ref = m.key._moId
        info = m.mountInfo
        totals = path_totals(luns.get(ref, []))
        rows.append(
            {
                "host": names.get(ref) or ref,
                "moref": ref,
                "accessible": getattr(info, "accessible", None),
                "mounted": getattr(info, "mounted", None),
                "access_mode": getattr(info, "accessMode", None),
                "inaccessible_reason": getattr(info, "inaccessibleReason", None),
                "paths": totals or None,
            }
        )
    return rows


def unclear_mounts(mounts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Gaps for hosts where vCenter does not say whether the datastore is accessible."""
    reason = "Whether it can access the datastore could not be read."
    return [
        {"item": m["host"], "moref": m["moref"], "reason": reason}
        for m in mounts
        if m["accessible"] is None and m["mounted"] is not False
    ]


def analyze_mounts(datastore: str, mounts: list[dict[str, Any]]) -> list[Problem]:
    out = []
    for m in mounts:
        if m["accessible"] is False or m["mounted"] is False:
            state = "inaccessible" if m["accessible"] is False else "not mounted"
            out.append(
                _p(
                    "critical",
                    "datastore_mounts",
                    f"Datastore {datastore} is {state} on host {m['host']}",
                    entity=m["host"],
                    moref=m["moref"],
                    evidence={
                        "datastore": datastore,
                        "reason": m["inaccessible_reason"],
                        "paths": m["paths"],
                    },
                    rule="mounted and accessible on every attached host",
                    next_tool="get_storage_paths",
                )
            )
    return out


__all__ = [
    "DEVICE_ID",
    "HOST_STORAGE_PROPS",
    "analyze_absent",
    "analyze_mounts",
    "analyze_paths",
    "backing_gaps",
    "backing_of",
    "datastores_by_device",
    "device_ids",
    "extents_of",
    "lun_rows",
    "mount_rows",
    "path_totals",
    "unclear_mounts",
]
