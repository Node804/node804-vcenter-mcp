"""Cluster tools: list_clusters, get_cluster_capacity, check_maintenance_readiness."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Annotated, Any

from node804_mcp_toolkit import FieldsList, Mode, Pagination, Pattern, VerboseFlag
from pydantic import Field
from pyVmomi import vim

from ..vsphere import clusters as C
from ..vsphere import maintenance as M
from ..vsphere.collect import Retrieved, enum_str, moref, names_for, retrieve_objects
from ..vsphere.health import sort_problems
from ..vsphere.inventory import CLUSTER_PROPS, collect_clusters, resolve_entity
from ._common import (
    ToolContext,
    VCenterParam,
    cache_key,
    gap_note,
    partial_note,
    shape_rows,
    soap_call,
)

CLUSTER_FIELDS = (
    "status",
    "hosts",
    "effective_hosts",
    "cpu_ghz",
    "memory_gb",
    "ha_enabled",
    "admission_control",
    "drs_enabled",
    "drs_automation",
    "config_issues",
)


def _vm_refs(raw: Retrieved) -> list[Any]:
    return [vm for r in raw.rows for vm in r.get("vm") or []]


def _cluster_gaps(cluster: dict[str, Any], hosts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Hosts, or lists of their VMs, that are missing from what vCenter returned."""
    gaps = []
    hidden = C.hidden_hosts(cluster)
    if hidden is None:
        gaps.append({"item": "hosts", "reason": "The cluster's host count could not be read."})
    elif hidden:
        reason = f"vCenter counts {hidden + len(hosts)} hosts but lists {len(hosts)}."
        gaps.append({"item": "hosts", "reason": reason})
    elif not hosts:
        gaps.append({"item": "hosts", "reason": "No hosts are visible in this cluster."})
    for h in hosts:
        if "vm" not in h:
            item = h.get("name") or h["moref"]
            gaps.append({"item": item, "reason": "Its list of VMs could not be read."})
    return gaps


def _capacity(si: Any, key: str, cluster: str, host_failures: int) -> dict[str, Any]:
    found = resolve_entity(si, key, "cluster", cluster)
    if "obj" not in found:
        return found
    got = retrieve_objects(si, [found["obj"]], CLUSTER_PROPS)
    if not got.rows:
        return {"error": f"Cluster {cluster} could not be read."}
    row = C.cluster_row(got.rows[0])
    raw_hosts = retrieve_objects(si, got.rows[0].get("host") or [], C.CAPACITY_HOST_PROPS)
    usable, excluded, unknown = C.split_hosts(C.capacity_host(r) for r in raw_hosts.rows)
    raw_vms = retrieve_objects(si, _vm_refs(raw_hosts), C.CAPACITY_VM_PROPS)
    vms = [C.capacity_vm(r) for r in raw_vms.rows]
    reduced = C.capacity_level(usable, vms, host_failures)
    problems = C.analyze_capacity(reduced, host_failures, found["name"], found["moref"])
    partial = partial_note(got, raw_hosts, raw_vms)
    unknown += _cluster_gaps(got.rows[0], raw_hosts.rows) + C.unsized_vms(vms)
    out: dict[str, Any] = {
        "name": found["name"],
        "moref": found["moref"],
        "verdict": "unknown" if unknown or partial else C.verdict_for(problems),
        "n": C.capacity_level(usable, vms, 0),
        f"n_minus_{host_failures}": reduced,
        "problems": sort_problems(problems),
        "ha": {
            k: row[k]
            for k in (
                "ha_enabled",
                "admission_control",
                "admission_control_policy",
                "failover_level_now",
            )
            if row[k] is not None
        },
    }
    if excluded:
        out["hosts_excluded"] = excluded
    return out | gap_note(unknown) | partial


@dataclass
class _Evidence:
    """What a readiness check read, and what it could not."""

    reads: list[Retrieved] = field(default_factory=list)
    unknown: list[dict[str, Any]] = field(default_factory=list)

    def read(self, si: Any, objs: list[Any], props: Any) -> Retrieved:
        got = retrieve_objects(si, objs, props)
        self.reads.append(got)
        return got

    def gap(self, item: str, reason: str) -> None:
        self.unknown.append({"item": item, "reason": reason})


def _settled(me: dict[str, Any]) -> dict[str, Any] | None:
    """A verdict that needs no further checks."""
    if me["maintenance"]:
        return {"verdict": "already_in_maintenance"}
    if me["state"] in (None, "connected"):
        return None
    problem = {
        "severity": "critical",
        "check": "maintenance",
        "summary": f"Host {me['name']} is {me['state']}; vCenter cannot move its VMs.",
        "rule": "host is connected",
        "next": "query_events",
    }
    return {"verdict": "blocked", "problems": [problem]}


def _parent_cluster(si: Any, parent: Any, seen: _Evidence) -> dict[str, Any] | None:
    """The cluster's properties, {} for a standalone host, None when its hosts are unknown."""
    if parent is None:
        seen.gap("cluster", "The host's parent is not visible.")
        return None
    if not isinstance(parent, vim.ClusterComputeResource):
        return {}
    got = seen.read(si, [parent], CLUSTER_PROPS)
    raw = got.rows[0] if got.rows else {}
    if "host" not in raw or raw.get("configurationEx") is None:
        seen.gap("cluster", "The cluster's hosts, rules or DRS settings could not be read.")
    return raw if "host" in raw else None


def _refs(raw: dict[str, Any], prop: str) -> list[str | None] | None:
    """Morefs in a list property; None when vCenter did not return it."""
    return [moref(o) for o in raw[prop]] if prop in raw else None


def _other_hosts(
    si: Any, cluster: dict[str, Any] | None, me: str, seen: _Evidence
) -> dict[str, list[dict[str, Any]]]:
    """The rest of the cluster: usable, maybe (unreadable), excluded and lost hosts."""
    listed = [h for h in (cluster or {}).get("host") or [] if moref(h) != me]
    raw = seen.read(si, listed, C.MAINTENANCE_HOST_PROPS)
    rows = {}
    for r in raw.rows:
        networks = _refs(r, "network")
        rows[r["moref"]] = {
            **C.capacity_host(r),
            "vmotion": M.has_vmotion(r),
            "networks": None if networks is None else set(networks),
        }
    usable, excluded, lost = C.split_hosts(rows.values())
    unreadable = [
        rows[h["moref"]] for h in lost if rows[h["moref"]]["state"] in (None, "connected")
    ]
    hidden = C.hidden_hosts(cluster) if cluster else 0
    if hidden is None:
        seen.gap("hosts", "The cluster's host count could not be read, so some may be hidden.")
        hidden = 1
    elif hidden:
        seen.gap("hosts", f"vCenter counts {hidden} more host(s) than it lists.")
    nobody = {"moref": None, "vmotion": None, "networks": None, "mem_mb": None}
    return {
        "usable": usable,
        "maybe": unreadable + [nobody] * max(0, hidden),
        "excluded": excluded,
        "lost": lost,
    }


def _running_vms(rows: list[dict[str, Any]], seen: _Evidence) -> list[dict[str, Any]]:
    running = []
    for r in rows:
        power = enum_str(r.get("runtime.powerState"))
        if power is None:
            seen.gap(r.get("name") or r["moref"], "Power state could not be read.")
        if power != "poweredOn":
            continue
        running.append(
            {
                "name": r.get("name"),
                "moref": r["moref"],
                "connection_state": enum_str(r.get("runtime.connectionState")),
                "tools_installer": r.get("runtime.toolsInstallerMounted"),
                "memory_mb": r.get("config.hardware.memoryMB"),
                "devices": r.get("config.hardware.device"),
                "datastores": _refs(r, "datastore"),
                "networks": _refs(r, "network"),
            }
        )
    return running


def _move(
    si: Any,
    me: dict[str, Any],
    vm_rows: list[dict[str, Any]],
    running: list[dict[str, Any]],
    cluster: dict[str, Any] | None,
    others: dict[str, list[dict[str, Any]]],
    seen: _Evidence,
) -> M.Move:
    """Read what the running VMs depend on."""
    stores = [d for r in vm_rows for d in r.get("datastore") or []]
    raw_ds = seen.read(si, stores, ["name", "host"])
    names = names_for(si, [n for r in vm_rows for n in r.get("network") or []])
    names |= {r["moref"]: r.get("name", "") for r in raw_ds.rows}
    cfg, summary = (cluster or {}).get("configurationEx"), (cluster or {}).get("summary")
    raw_members = seen.read(si, M.separated_vms(cfg), ["runtime.powerState", "runtime.host"])
    unmovable = [h for h in others["usable"] if h["vmotion"] is False]
    lost = {h["moref"] for h in others["lost"]} - {h["moref"] for h in others["maybe"]}
    return M.Move(
        host=me,
        vms=running,
        destinations=others["usable"],
        maybes=others["maybe"],
        stuck={h["moref"] for h in unmovable} | lost,
        reach={r["moref"]: M.reachable(r.get("host")) for r in raw_ds.rows},
        names=names,
        cfg=cfg,
        # Without the summary EVC is unknown; _other_hosts has already recorded that gap.
        evc_off=bool(summary) and not C.cluster_row(cluster or {})["evc_mode"],
        members={
            r["moref"]: {
                "power": enum_str(r.get("runtime.powerState")),
                "host": moref(r.get("runtime.host")),
            }
            for r in raw_members.rows
        },
    )


def _verdict(problems: list[dict[str, Any]], complete: bool) -> str:
    severities = {p["severity"] for p in problems}
    if "critical" in severities:
        return "blocked"
    if not complete:
        return "incomplete"
    return "ready_with_warnings" if "warning" in severities else "ready"


def _readiness(si: Any, key: str, host: str) -> dict[str, Any]:
    found = resolve_entity(si, key, "host", host)
    if "obj" not in found:
        return found
    seen = _Evidence()
    got = seen.read(si, [found["obj"]], C.MAINTENANCE_HOST_PROPS)
    if not got.rows:
        return {"error": f"Host {host} could not be read."}
    raw = got.rows[0]
    me = {**C.capacity_host(raw), "name": found["name"], "vmotion": M.has_vmotion(raw)}
    base = {"name": found["name"], "moref": found["moref"]}
    settled = _settled(me)
    if settled:
        return base | settled | partial_note(got)
    needed = ("state", "maintenance", "vmotion", "cpu_used_mhz", "mem_used_mb")
    if any(me[k] is None for k in needed):
        seen.gap(found["name"], "Host state, usage or vMotion setup could not be read.")

    cluster = _parent_cluster(si, raw.get("parent"), seen)
    others = _other_hosts(si, cluster, found["moref"], seen)
    if "vm" not in raw:
        seen.gap(found["name"], "Its list of VMs could not be read.")
    raw_vms = seen.read(si, raw.get("vm") or [], C.MAINTENANCE_VM_PROPS)
    running = _running_vms(raw_vms.rows, seen)
    findings = M.Findings()
    if running:
        move = _move(si, me, raw_vms.rows, running, cluster, others, seen)
        findings = M.analyze_move(move, cluster_known=cluster is not None)
    problems = sort_problems(findings.problems)
    unknown = seen.unknown + findings.unknown
    partial = partial_note(*seen.reads)
    complete = not (unknown or partial or (others["lost"] and running))
    out: dict[str, Any] = {
        **base,
        "verdict": _verdict(problems, complete),
        "vms_to_move": len(running),
        "destinations": [h["name"] for h in others["usable"] if h["vmotion"] is not False],
        "problems": problems[:60],
        "not_checked": list(M.NOT_CHECKED),
    }
    if len(problems) > 60:
        out["problems_truncated"] = len(problems) - 60
    if others["excluded"]:
        out["hosts_excluded"] = others["excluded"]
    return out | gap_note(unknown + others["lost"]) | partial


def register_cluster_tools(ctx: ToolContext) -> None:
    @ctx.gate.tool(ctx.mcp, required=Mode.READ)
    async def list_clusters(
        vcenter: VCenterParam = None,
        pattern: Pattern = None,
        verbose: VerboseFlag = False,
        fields: FieldsList = None,
        pagination: Pagination = Pagination(),
    ) -> dict[str, Any]:
        """Clusters: hosts (total and effective), CPU/memory size, HA and admission
        control, DRS and its automation level, status, config issues. Verbose adds
        the admission-control policy, EVC mode and vSAN. A missing field was not
        readable; it does not mean "off". Use get_cluster_capacity for headroom."""

        def run(si: Any) -> dict[str, Any]:
            raw = collect_clusters(si)
            rows = sorted(
                (C.cluster_row(r) for r in raw.rows), key=lambda r: (r["name"] or "").lower()
            )
            shape: dict[str, Any] = {"pattern": pattern, "fields": fields, "verbose": verbose}
            shaped = shape_rows(rows, default_fields=CLUSTER_FIELDS, pagination=pagination, **shape)
            return shaped | partial_note(raw)

        return await soap_call(ctx, vcenter, run)  # type: ignore[no-any-return]

    @ctx.gate.tool(ctx.mcp, required=Mode.READ)
    async def get_cluster_capacity(
        cluster: Annotated[str, Field(description="Cluster name or moref (domain-c7).")],
        host_failures: Annotated[int, Field(ge=1, le=4, description="Hosts to lose. 1 = N-1.")] = 1,
        vcenter: VCenterParam = None,
    ) -> dict[str, Any]:
        """Can this cluster lose a host? CPU and memory load now (N) and after losing the
        largest host(s) (N-1).

        Counts connected hosts that are not in maintenance. ``verdict`` is for the
        reduced cluster: fits, tight, does_not_fit, or ``unknown`` when any host's
        state or usage could not be read. Load is a point-in-time reading: check
        a busy hour too. memory_configured_pct above 100 means the VMs would rely
        on overcommit if they used all their memory.
        """

        key = cache_key(ctx, vcenter)
        return await soap_call(  # type: ignore[no-any-return]
            ctx, vcenter, lambda si: _capacity(si, key, cluster, host_failures)
        )

    @ctx.gate.tool(ctx.mcp, required=Mode.READ)
    async def check_maintenance_readiness(
        host: Annotated[str, Field(description="Host name or moref (host-45).")],
        vcenter: VCenterParam = None,
    ) -> dict[str, Any]:
        """Before maintenance mode: can every running VM leave this host?

        Checks the room on the other hosts, vMotion adapters, DRS automation and
        overrides, required VM-Host and anti-affinity rules, and for each running
        VM its datastores, networks and host-bound devices (passthrough, SR-IOV,
        host CD drives). It changes nothing.

        ``verdict``: ready, ready_with_warnings, blocked, already_in_maintenance, or
        ``incomplete`` when something could not be read. Critical problems are
        blockers. Each VM's destination is checked on its own: that VMs sharing few
        possible hosts all fit together is not proven. A VM named vCLS* gets warnings
        instead of blockers, because the name suggests a system VM; confirm it is one.
        ``not_checked`` lists what a person still has to confirm.
        """

        key = cache_key(ctx, vcenter)
        return await soap_call(  # type: ignore[no-any-return]
            ctx, vcenter, lambda si: _readiness(si, key, host)
        )


__all__ = ["register_cluster_tools"]
