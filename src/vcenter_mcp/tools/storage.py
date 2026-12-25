"""Storage joins: get_storage_paths, get_datastore_backing."""

from __future__ import annotations

from typing import Annotated, Any

from node804_mcp_toolkit import Mode, Pagination, VerboseFlag
from pydantic import Field
from pyVmomi import vim

from ..vsphere import storage as S
from ..vsphere.collect import enum_str, gib, retrieve, retrieve_objects
from ..vsphere.health import sort_problems
from ..vsphere.inventory import resolve_entity
from ._common import (
    ToolContext,
    VCenterParam,
    cache_key,
    gap_note,
    partial_note,
    shape_rows,
    soap_call,
)

LUN_FIELDS = (
    "naa",
    "datastores",
    "policy",
    "paths",
    "usable_paths",
    "dead_paths",
    "local",
)


def _read_luns(
    raw: Any, names: dict[str, list[str]], devices: set[str] | None
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """LUN rows for the hosts in ``raw``, gaps for unreadable hosts, and the hosts read."""
    rows: list[dict[str, Any]] = []
    gaps = []
    read = {}
    for r in raw.rows:
        state = enum_str(r.get("runtime.connectionState"))
        luns = S.lun_rows(r, names) if state == "connected" else None
        reason = None
        if state != "connected":
            reason = f"Host is {state or 'in unknown state'}; its paths are not current."
        elif luns is None:
            reason = "Host storage configuration could not be read."
        elif devices is not None:
            luns = [row for row in luns if str(row["naa"]).lower() in devices]
        if reason:
            gaps.append(
                {"item": r.get("name") or r["moref"], "moref": r["moref"], "reason": reason}
            )
        if luns is not None:
            read[r["moref"]] = r
            rows += luns
    return rows, gaps, read


def _path_scope(
    si: Any, key: str, host: str | None, datastore: str | None
) -> tuple[list[Any] | None, set[str] | None, dict[str, Any] | None]:
    """``(hosts, devices, failure)``. None for hosts or devices means all of them."""
    hosts: list[Any] | None = None
    devices: set[str] | None = None
    if datastore:
        found = resolve_entity(si, key, "datastore", datastore)
        if "obj" not in found:
            return None, None, found
        got = retrieve_objects(si, [found["obj"]], ["info", "host"])
        row = got.rows[0] if got.rows else {}
        devices = {d.lower() for d in S.extents_of(row.get("info"))}
        if not devices:
            error = (
                f"Datastore {found['name']} has no block device that can be read "
                "(NFS, vSAN, or no permission). Use get_datastore_backing."
            )
            return None, None, {"error": error, **partial_note(got)}
        hosts = [m.key for m in row.get("host") or []]
    if host:
        found = resolve_entity(si, key, "host", host)
        if "obj" not in found:
            return None, None, found
        hosts = [found["obj"]]
    return hosts, devices, None


def _storage_paths(
    si: Any, key: str, host: str | None, datastore: str | None, page: Pagination | None
) -> dict[str, Any]:
    """``page`` lists every LUN; None returns problems only."""
    hosts, devices, failure = _path_scope(si, key, host, datastore)
    if failure:
        return failure
    all_ds = retrieve(si, vim.Datastore, ["name", "info", "host"])
    raw = (
        retrieve(si, vim.HostSystem, S.HOST_STORAGE_PROPS)
        if hosts is None
        else retrieve_objects(si, hosts, S.HOST_STORAGE_PROPS)
    )
    rows, gaps, read = _read_luns(raw, S.datastores_by_device(all_ds.rows), devices)
    if not raw.rows:
        gaps.append({"item": "hosts", "reason": "No hosts are visible in this scope."})
    stores = [
        r
        for r in all_ds.rows
        if devices is None or devices & {d.lower() for d in S.extents_of(r.get("info"))}
    ]
    absent, more = S.analyze_absent(stores, rows, read)
    gaps += more
    problems = sort_problems(S.analyze_paths(rows) + absent)
    partial = partial_note(raw, all_ds)
    status = "problems_found" if problems else "no_problems_found"
    out: dict[str, Any] = {
        "status": "incomplete" if gaps or partial else status,
        "checked": {"hosts": len(read), "luns": len(rows), "paths": S.path_totals(rows)},
        "problems": problems[:60],
    }
    if len(problems) > 60:
        out["problems_truncated"] = len(problems) - 60
    if page:
        rows.sort(key=lambda r: (r["name"] or "", r["naa"]))
        out.update(shape_rows(rows, default_fields=LUN_FIELDS, pagination=page))
    return out | gap_note(gaps) | partial


def _find_datastore(si: Any, key: str, ident: str) -> dict[str, Any]:
    """Resolve a name, moref or device ID to a datastore."""
    if not S.DEVICE_ID.match(ident):
        return resolve_entity(si, key, "datastore", ident)
    every = retrieve(si, vim.Datastore, ["name", "info"])
    for r in every.rows:
        if ident.lower() in {d.lower() for d in S.extents_of(r.get("info"))}:
            return {"obj": r["_obj"], "name": r.get("name")}
    return {
        "error": f"No visible VMFS datastore uses device '{ident}'. It may be "
        "unformatted, an RDM, or not presented to these hosts.",
        **partial_note(every),
    }


def _extent_row(device: str, luns: list[dict[str, Any]]) -> dict[str, Any]:
    seen = [x for x in luns if str(x["naa"]).lower() == device.lower()]
    detail = seen[0] if seen else {}
    row = {
        "naa": device,
        **{k: detail.get(k) for k in ("vendor", "model", "capacity_gb", "policy")},
        "lun_numbers": sorted({n for x in seen for n in x["lun_numbers"]}),
    }
    return {k: v for k, v in row.items() if v not in (None, [])}


def _backing(si: Any, key: str, ident: str) -> dict[str, Any]:
    found = _find_datastore(si, key, ident)
    if "obj" not in found:
        return found
    props = (
        "name",
        "info",
        "host",
        "summary.type",
        "summary.capacity",
        "summary.freeSpace",
        "summary.accessible",
    )
    got = retrieve_objects(si, [found["obj"]], props)
    if not got.rows:
        return {"error": f"Datastore {ident} could not be read."}
    r = got.rows[0]
    name = r.get("name") or r["moref"]
    info = r.get("info")
    wanted = S.extents_of(info)
    raw = retrieve_objects(
        si,
        [m.key for m in r.get("host") or []],
        S.HOST_STORAGE_PROPS if wanted else ("name", "runtime.connectionState"),
    )
    luns, gaps, read = (
        _read_luns(raw, {d.lower(): [name] for d in wanted}, {d.lower() for d in wanted})
        if wanted
        else ([], [], {})
    )
    absent, more = S.analyze_absent([r], luns, read) if wanted else ([], S.backing_gaps(r))
    gaps += more
    by_host: dict[str, list[dict[str, Any]]] = {}
    for lun in luns:
        by_host.setdefault(lun["moref"], []).append(lun)
    mounts = S.mount_rows(
        r.get("host") or [], {h["moref"]: h.get("name", "") for h in raw.rows}, by_host
    )
    gaps += S.unclear_mounts(mounts)
    out: dict[str, Any] = {
        "name": name,
        "moref": r["moref"],
        "type": r.get("summary.type"),
        "capacity_gb": gib(r.get("summary.capacity")),
        "free_gb": gib(r.get("summary.freeSpace")),
        "accessible": r.get("summary.accessible"),
        **S.backing_of(info, r.get("summary.type")),
        "extents": [_extent_row(device, luns) for device in wanted],
        "hosts": [{k: v for k, v in m.items() if v is not None} for m in mounts],
        "problems": sort_problems(S.analyze_mounts(name, mounts) + S.analyze_paths(luns) + absent),
    }
    out = {k: v for k, v in out.items() if v is not None}
    if gaps:
        out["unavailable"] = gaps[:20]
    out.update(partial_note(got, raw))
    return out


def register_storage_tools(ctx: ToolContext) -> None:
    @ctx.gate.tool(ctx.mcp, required=Mode.READ)
    async def get_storage_paths(
        vcenter: VCenterParam = None,
        host: Annotated[str | None, Field(description="Host name or moref.")] = None,
        datastore: Annotated[
            str | None, Field(description="Only LUNs behind this datastore (name or moref).")
        ] = None,
        verbose: VerboseFlag = False,
        pagination: Pagination = Pagination(),
    ) -> dict[str, Any]:
        """Multipath health of block storage (FC, iSCSI, SAS): dead paths, LUNs with no
        or only one usable path, and LUNs with fewer paths on one host than another.

        Problems only by default; ``verbose`` lists every LUN with its policy and
        path states. The comparison between hosts needs an unscoped or
        datastore-scoped call. ``no_problems_found`` means every host in scope was
        read; otherwise the status is ``incomplete`` and ``unavailable`` says why.
        NFS and vSAN have no block paths and are not covered.
        """

        key = cache_key(ctx, vcenter)
        return await soap_call(  # type: ignore[no-any-return]
            ctx,
            vcenter,
            lambda si: _storage_paths(si, key, host, datastore, pagination if verbose else None),
        )

    @ctx.gate.tool(ctx.mcp, required=Mode.READ)
    async def get_datastore_backing(
        datastore: Annotated[
            str, Field(description="Datastore name, moref, or a device ID (naa.600c0ff...).")
        ],
        vcenter: VCenterParam = None,
    ) -> dict[str, Any]:
        """What a datastore sits on, and which hosts can reach it.

        VMFS: each extent's NAA ID, LUN number, vendor, model and size, for matching
        to an array volume (HPE-MSA WWN). NFS: server and export. For every host:
        mounted, accessible, access mode and path states. Give a naa.* ID to go
        the other way, from an array volume to its datastore.
        """

        key = cache_key(ctx, vcenter)
        return await soap_call(  # type: ignore[no-any-return]
            ctx, vcenter, lambda si: _backing(si, key, datastore.strip())
        )


__all__ = ["register_storage_tools"]
