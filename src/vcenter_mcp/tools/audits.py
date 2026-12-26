"""Audit tools: audit_vms, audit_host_config, find_reclaimable_capacity,
get_lifecycle_compliance, audit_permissions."""

from __future__ import annotations

from typing import Annotated, Any

from node804_mcp_toolkit import Mode, Pagination, VerboseFlag
from pydantic import Field
from pyVmomi import vim, vmodl

from ..client import VCenterClient
from ..vsphere import host_config as H
from ..vsphere import lifecycle as L
from ..vsphere import performance as P
from ..vsphere import permissions as A
from ..vsphere import reclaim as R
from ..vsphere import vm_hygiene as V
from ..vsphere.audit import Audit, report, unknown_check
from ..vsphere.collect import enum_str, gib, moref, names_for, retrieve, retrieve_objects
from ..vsphere.inventory import resolve_entity
from ._common import (
    ToolContext,
    VCenterParam,
    cache_key,
    client_call,
    gap_note,
    partial_note,
    shape_rows,
    soap_call,
)

ClusterParam = Annotated[
    str | None, Field(description="Only this cluster (name or moref). Default: everything.")
]
CheckParam = Annotated[
    str | None, Field(description="Return only this check, with pagination over its items.")
]


def _cluster_hosts(
    si: Any, key: str, cluster: str | None
) -> tuple[set[str | None] | None, dict[str, Any] | None]:
    """``(host morefs, failure)``. None for the hosts means every host."""
    if not cluster:
        return None, None
    found = resolve_entity(si, key, "cluster", cluster)
    if "obj" not in found:
        return None, found
    got = retrieve_objects(si, [found["obj"]], ["host"])
    if not got.rows or got.rows[0].get("host") is None:
        return None, {"error": f"The hosts of cluster {found['name']} could not be read."}
    return {moref(h) for h in got.rows[0]["host"]}, None


def _split_vms(
    rows: list[dict[str, Any]], hosts: set[str | None] | None, audit: Audit
) -> tuple[list[dict[str, Any]], int]:
    """VMs in scope without templates, and the number of templates."""
    vms, templates = [], 0
    for r in rows:
        ref = moref(r.get("runtime.host"))
        if hosts is not None and ref is None:
            audit.gap(r.get("name") or r["moref"], "Its host is unknown, so is its cluster.")
        elif hosts is not None and ref not in hosts:
            continue
        elif r.get("config.template"):
            templates += 1
        else:
            vms.append(r)
    if not rows:
        audit.gap("vms", "No VMs are visible.")
    return vms, templates


def _audit_vms(
    si: Any, key: str, cluster: str | None, check: str | None, page: Pagination
) -> dict[str, Any]:
    hosts, failure = _cluster_hosts(si, key, cluster)
    if failure:
        return failure
    audit = Audit()
    raw = retrieve(si, vim.VirtualMachine, V.HYGIENE_VM_PROPS)
    vms, templates = _split_vms(raw.rows, hosts, audit)
    V.analyze_vms(vms, audit)
    partial = partial_note(raw)
    out = report(
        audit,
        V.hygiene_rules(),
        checked={"vms": len(vms), "templates": templates},
        not_checked=V.NOT_CHECKED,
        partial=partial,
        check=check,
        page=page,
    )
    return out | gap_note(audit.gaps) | partial


def _readable_hosts(
    rows: list[dict[str, Any]], hosts: set[str | None] | None, audit: Audit
) -> list[dict[str, Any]]:
    """Connected hosts in scope; the others are gaps, because their settings may be stale."""
    out = []
    in_scope = [r for r in rows if hosts is None or r["moref"] in hosts]
    for r in in_scope:
        state = enum_str(r.get("runtime.connectionState"))
        if state == "connected":
            out.append(r)
        else:
            audit.gap(r.get("name") or r["moref"], f"Host is {state or 'in an unknown state'}.")
    for ref in sorted(str(h) for h in (hosts or set()) - {r["moref"] for r in rows}):
        audit.gap(ref, "vCenter lists this host in the cluster but does not show it.")
    if not in_scope:
        audit.gap("hosts", "No hosts are visible in this scope.")
    return out


def _audit_hosts(
    si: Any, key: str, cluster: str | None, check: str | None, page: Pagination
) -> dict[str, Any]:
    scope, failure = _cluster_hosts(si, key, cluster)
    if failure:
        return failure
    audit = Audit()
    raw = retrieve(si, vim.HostSystem, H.HOST_CONFIG_PROPS)
    stores = retrieve(si, vim.Datastore, ("name", "host", "summary.multipleHostAccess"))
    hosts = _readable_hosts(raw.rows, scope, audit)
    members: dict[str, list[dict[str, Any]]] = {}
    for h in hosts:
        H.analyze_hardening(h, audit)
        if isinstance(h.get("parent"), vim.ClusterComputeResource):
            members.setdefault(moref(h["parent"]) or "", []).append(h)
    compared = {ref: group for ref, group in members.items() if len(group) > 1}
    names = names_for(si, [group[0]["parent"] for group in compared.values()])
    for ref, group in compared.items():
        H.analyze_drift(names.get(ref) or ref, group, stores.rows, audit)
    partial = partial_note(raw, stores)
    out = report(
        audit,
        H.HOST_RULES,
        checked={"hosts": len(hosts), "clusters_compared": len(compared)},
        not_checked=H.NOT_CHECKED,
        partial=partial,
        check=check,
        page=page,
    )
    return out | gap_note(audit.gaps) | partial


def _sizing(si: Any, vms: list[dict[str, Any]], days: int, audit: Audit) -> dict[str, Any]:
    """Judge VM sizes from history; returns what to report about the window."""
    hours = days * 24
    pm = si.content.perfManager
    interval = P.choose_interval(pm.historicalInterval or [], hours, 0)
    if interval is None:
        audit.gap("VM sizing", f"No enabled statistics interval keeps {days} days of history.")
        return {"days": days, "vms_judged": 0}
    plan = P.plan_query(pm.perfCounter, R.SIZING_METRICS, interval)
    audit.gaps += plan.unavailable
    judged = 0
    if plan.ids and vms:
        start, end = P.window(si, hours, 0)
        targets = [(vm["_obj"], vm.get("config.hardware.numCPU")) for vm in vms]
        got = P.query(si, targets, plan, interval, start, end)
        judged = R.analyze_sizing(vms, got, plan, interval, hours * 3600, audit)
    return {"days": days, "interval": interval.describe(), "vms_judged": judged}


def _reclaim(
    si: Any, key: str, cluster: str | None, days: int, check: str | None, page: Pagination
) -> dict[str, Any]:
    scope, failure = _cluster_hosts(si, key, cluster)
    if failure:
        return failure
    audit = Audit()
    raw = retrieve(si, vim.VirtualMachine, R.RECLAIM_VM_PROPS)
    raw_stores = retrieve(si, vim.Datastore, R.RECLAIM_DATASTORE_PROPS)
    vms, templates = _split_vms(raw.rows, scope, audit)
    stores = [
        d
        for d in raw_stores.rows
        if scope is None or scope & {moref(m.key) for m in d.get("host") or []}
    ]
    running, found = R.analyze_storage(vms, audit)
    R.analyze_datastores(stores, audit)
    window = _sizing(si, running, days, audit)
    partial = partial_note(raw, raw_stores)
    out = report(
        audit,
        R.reclaim_rules(),
        checked={"vms": len(vms), "templates": templates, "datastores": len(stores)},
        not_checked=R.NOT_CHECKED,
        partial=partial,
        check=check,
        page=page,
    )
    out |= {"totals": {"storage_gb": gib(found)}, "window": window}
    return out | gap_note(audit.gaps) | partial


def _lifecycle(client: VCenterClient) -> dict[str, Any]:
    def inventory(si: Any) -> tuple[Any, Any]:
        clusters = retrieve(si, vim.ClusterComputeResource, ["name"])
        return clusters, retrieve(si, vim.HostSystem, ["name", "parent"])

    clusters, hosts = client.soap(inventory)
    audit = Audit()
    names = {h["moref"]: h.get("name") or h["moref"] for h in hosts.rows}
    rows = [
        L.cluster_compliance(
            client, {"name": c.get("name") or c["moref"], "moref": c["moref"]}, names, audit
        )
        for c in clusters.rows
    ]
    for h in hosts.rows:
        if not isinstance(h.get("parent"), vim.ClusterComputeResource):
            audit.gap(names[h["moref"]], "Host is not in a cluster; its compliance is not read.")
    if not rows:
        audit.gap("clusters", "No clusters are visible.")
    partial = partial_note(clusters, hosts)
    known = sum(1 for r in rows if r["status"] != "unknown")
    out = report(
        audit,
        L.lifecycle_rules(),
        checked={"clusters": known},
        not_checked=L.NOT_CHECKED,
        partial=partial,
    )
    out["clusters"] = sorted(rows, key=lambda r: str(r["name"]).lower())
    return out | gap_note(audit.gaps) | partial


def _own_privileges(si: Any) -> tuple[str | None, set[str]]:
    """The session's user and its privileges at the inventory root."""
    user = getattr(si.content.sessionManager.currentSession, "userName", None)
    if not user:
        return None, set()
    try:
        result = si.content.authorizationManager.FetchUserPrivilegeOnEntities(
            entities=[si.content.rootFolder], userName=user
        )
    except vim.fault.NotAuthenticated:
        raise  # the client logs in again
    except vmodl.MethodFault:
        return user, set()
    return user, {p.privId for r in result or [] for p in r.privAvailability or [] if p.isGranted}


def _permissions(si: Any, check: str | None, page: Pagination, verbose: bool) -> dict[str, Any]:
    manager = si.content.authorizationManager
    roles = list(manager.roleList or [])
    permissions = list(manager.RetrieveAllPermissions() or [])
    audit = Audit()
    names = names_for(si, [p.entity for p in permissions])
    rows = A.assignment_rows(permissions, {r.roleId: r for r in roles}, names, audit)
    A.analyze_assignments(rows, moref(si.content.rootFolder), audit)
    A.analyze_roles(roles, rows, audit)
    A.analyze_own_account(*_own_privileges(si), audit)
    out = report(
        audit,
        A.PERMISSION_RULES,
        checked={"permissions": len(rows), "roles": len(roles)},
        not_checked=A.NOT_CHECKED,
        partial={},
        check=check,
        page=page,
    )
    if verbose:
        out["assignments"] = shape_rows(rows, default_fields=(), verbose=True, pagination=page)
    return out | gap_note(audit.gaps)


def register_audit_tools(ctx: ToolContext) -> None:
    @ctx.gate.tool(ctx.mcp, required=Mode.READ)
    async def audit_vms(
        vcenter: VCenterParam = None,
        cluster: ClusterParam = None,
        check: CheckParam = None,
        pagination: Pagination = Pagination(),
    ) -> dict[str, Any]:
        """VM hygiene: which VMs need tidying up?

        Orphaned or inaccessible VMs, unanswered questions, VMware Tools missing,
        stopped or old, connected CD media, CPU and memory limits, emulated or
        disconnected network adapters, old virtual hardware, guest OS mismatch and
        duplicate names. Templates are only counted.

        Findings are grouped by check with a full count and the first 10 VMs; pass
        ``check`` to page through one. ``no_findings`` means every VM in scope was
        read; ``incomplete`` means some data is missing: see ``unavailable`` /
        ``partial``. VMs named vCLS* are usually system VMs.
        """

        key = cache_key(ctx, vcenter)
        return unknown_check(check, V.hygiene_rules()) or await soap_call(
            ctx, vcenter, lambda si: _audit_vms(si, key, cluster, check, pagination)
        )

    @ctx.gate.tool(ctx.mcp, required=Mode.READ)
    async def audit_host_config(
        vcenter: VCenterParam = None,
        cluster: ClusterParam = None,
        check: CheckParam = None,
        pagination: Pagination = Pagination(),
    ) -> dict[str, Any]:
        """ESXi hardening, and settings that differ between hosts of one cluster.

        Hardening follows the vSphere 8 Security Configuration Guide: lockdown, SSH and
        Shell, time, syslog, account lockout, timeouts, standard switch security.
        ``drift_*`` checks compare build, time, DNS, switches, port groups and VLANs,
        shared datastores, services and the audited options. The value most hosts share
        is the reference, which does not prove it is the right one.

        Findings are grouped by check; pass ``check`` to page through one. Hosts that
        are not connected are not audited and make the status ``incomplete``. A finding
        can be a deliberate choice: ask before calling it a mistake.
        """

        key = cache_key(ctx, vcenter)
        return unknown_check(check, H.HOST_RULES) or await soap_call(
            ctx, vcenter, lambda si: _audit_hosts(si, key, cluster, check, pagination)
        )

    @ctx.gate.tool(ctx.mcp, required=Mode.READ)
    async def find_reclaimable_capacity(
        vcenter: VCenterParam = None,
        cluster: ClusterParam = None,
        days: Annotated[
            int, Field(ge=1, le=365, description="History used to judge VM sizes.")
        ] = 7,
        check: CheckParam = None,
        pagination: Pagination = Pagination(),
    ) -> dict[str, Any]:
        """Where could storage, CPU or memory be won back?

        Powered-off and suspended VMs, snapshots over the age threshold, datastores
        without VMs, and running VMs whose peak CPU or active memory stayed low for
        ``days``. These are candidates, never proof that something can be deleted or
        shrunk: always report ``not_checked``.

        ``totals.storage_gb`` covers powered-off and suspended VMs and old snapshots.
        A longer window uses coarser samples, which flatten peaks. VMs with too little
        history are under ``unavailable``.
        """

        key = cache_key(ctx, vcenter)
        return unknown_check(check, R.reclaim_rules()) or await soap_call(
            ctx, vcenter, lambda si: _reclaim(si, key, cluster, days, check, pagination)
        )

    @ctx.gate.tool(ctx.mcp, required=Mode.READ)
    async def get_lifecycle_compliance(vcenter: VCenterParam = None) -> dict[str, Any]:
        """Do the hosts match their cluster's vSphere Lifecycle Manager (vLCM) image?

        Reads the result of the last check and its age; it never starts a new one.
        Clusters that use baselines instead of an image, hosts outside a cluster and
        clusters without a result are ``unavailable``: unknown, not compliant.
        ``impact`` says what remediation would need, such as a reboot. Compliant means
        "matches the image", not "fully patched".
        """

        return await client_call(ctx, vcenter, _lifecycle)  # type: ignore[no-any-return]

    @ctx.gate.tool(ctx.mcp, required=Mode.READ)
    async def audit_permissions(
        vcenter: VCenterParam = None,
        check: CheckParam = None,
        verbose: VerboseFlag = False,
        pagination: Pagination = Pagination(),
    ) -> dict[str, Any]:
        """Who has administrator rights in vCenter, and which roles are risky?

        Administrator-equivalent grants to users and groups, custom roles with sensitive
        privileges, unused roles, root permissions that do not propagate, and whether
        this server's own account can do more than read. ``verbose`` adds every
        assignment. Group members and global permissions are not visible here, so this
        is never the full list of who has access: report ``not_checked``.
        """

        return unknown_check(check, A.PERMISSION_RULES) or await soap_call(
            ctx, vcenter, lambda si: _permissions(si, check, pagination, verbose)
        )


__all__ = ["register_audit_tools"]
