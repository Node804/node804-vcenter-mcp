"""Performance tools: get_performance (one VM or host), find_contention (everything)."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from node804_mcp_toolkit import Mode
from pydantic import Field
from pyVmomi import vim

from ..vsphere import performance as P
from ..vsphere.collect import enum_str, iso, moref, retrieve, retrieve_objects
from ..vsphere.health import sort_problems
from ..vsphere.inventory import collect_hosts, resolve_entity
from ._common import ToolContext, VCenterParam, cache_key, gap_note, partial_note, soap_call

VM_PERF_PROPS = (
    "name",
    "runtime.powerState",
    "runtime.host",
    "config.hardware.numCPU",
    "config.template",
)


def _gap(row: dict[str, Any], reason: str) -> dict[str, Any]:
    return {"item": row.get("name") or row["moref"], "moref": row["moref"], "reason": reason}


def _scan(
    si: Any, rows: list[dict[str, Any]], kind: str, minutes: int
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Sample ``rows`` in real time. Returns (rows with metrics, gaps)."""
    if not rows:
        return [], []
    wanted, metrics = (
        (P.CONTENTION_VM_KEYS, P.VM_METRICS)
        if kind == "vm"
        else (P.CONTENTION_HOST_KEYS, P.HOST_METRICS)
    )
    plan = P.plan_query(
        si.content.perfManager.perfCounter, [m for m in metrics if m.key in wanted], P.REALTIME
    )
    start, end = P.window(si, minutes / 60, 0)
    got = P.query(si, [(r["_obj"], r.get("vcpu")) for r in rows], plan, P.REALTIME, start, end)
    checked = []
    gaps: list[dict[str, Any]] = [{**u, "item": f"{kind}:{u['item']}"} for u in plan.unavailable]
    for row in rows:
        sampled = got.get(row["moref"])
        if sampled is None:
            gaps.append(_gap(row, "No real-time samples (just started, or deleted)."))
            continue
        checked.append({**row, "kind": kind, "metrics": sampled.metrics})
        lost = sorted(m.key for m in P.missing_metrics(plan, sampled, row.get("vcpu")))
        lost += [f"{k} on {', '.join(v)}" for k, v in sampled.silent.items()]
        if lost:
            gaps.append(_gap(row, f"No samples for {', '.join(lost)}."))
    return checked, gaps


def _highest(rows: list[dict[str, Any]], *keys: str) -> list[dict[str, Any]]:
    """Top five by the worst of ``keys``, even when below the thresholds."""
    scored = []
    for r in rows:
        values = [r["metrics"][k]["avg"] for k in keys if k in r["metrics"]]
        if values and max(values) > 0:
            scored.append({"name": r["name"], "moref": r["moref"], "avg": max(values)})
    return sorted(scored, key=lambda s: -s["avg"])[:5]


def _performance(
    si: Any, key: str, entity_type: str, entity: str, hours: float, end_hours_ago: float
) -> dict[str, Any]:
    found = resolve_entity(si, key, entity_type, entity)
    if "obj" not in found:
        return found
    is_vm = entity_type == "vm"
    props = VM_PERF_PROPS if is_vm else ("name", "runtime.connectionState")
    got = retrieve_objects(si, [found["obj"]], props)
    raw = got.rows[0] if got.rows else {}
    vcpus = raw.get("config.hardware.numCPU")
    state = {
        "power_state": enum_str(raw.get("runtime.powerState")),
        "connection_state": enum_str(raw.get("runtime.connectionState")),
    }
    base = {
        "name": found["name"],
        "moref": found["moref"],
        "vcpu": vcpus,
        **state,
    }
    base = {k: v for k, v in base.items() if v is not None}
    pm = si.content.perfManager
    history = [] if hours + end_hours_ago <= P.REALTIME_HOURS else pm.historicalInterval
    interval = P.choose_interval(history or [], hours, end_hours_ago)
    if interval is None:
        return {
            "error": "No enabled statistics interval keeps data that far back. "
            "Use a shorter or more recent window.",
            **base,
        }
    metrics = P.VM_METRICS if is_vm else P.HOST_METRICS
    plan = P.plan_query(pm.perfCounter, metrics, interval)
    start, end = P.window(si, hours, end_hours_ago)
    sampled = P.query(si, [(found["obj"], vcpus)], plan, interval, start, end).get(found["moref"])
    if sampled is None:
        return {
            "error": "No performance samples for this window. The VM or host may have "
            "been off, disconnected or not yet created. This is not a zero reading.",
            "interval": interval.describe(),
            **base,
            **partial_note(got),
        }
    unavailable = list(plan.unavailable)
    for m in P.missing_metrics(plan, sampled, vcpus):
        reason = (
            "The vCPU count could not be read."
            if m.unit == "share" and not vcpus
            else f"vCenter returned no samples for {m.counter}."
        )
        unavailable.append({"item": m.key, "reason": reason})
    for item, devices in sampled.silent.items():
        unavailable.append({"item": item, "reason": f"No samples for {', '.join(devices)}."})
    row = {**base, "kind": entity_type, "metrics": sampled.metrics}
    out = {
        **base,
        "window": {
            "start": iso(start),
            "end": iso(end),
            "first_sample": iso(sampled.first),
            "last_sample": iso(sampled.last),
        },
        "interval": interval.describe(),
        "metrics": sampled.metrics,
        "problems": sort_problems(P.analyze_performance([row])),
    }
    if unavailable:
        out["unavailable"] = unavailable
    out.update(partial_note(got))
    return out


def _scope(si: Any, key: str, **wanted: str | None) -> dict[str, Any]:
    """``{kind: moref}`` for the names given, or the lookup's error or candidates."""
    scope: dict[str, Any] = {}
    for kind, ident in wanted.items():
        if ident:
            found = resolve_entity(si, key, kind, ident)
            if "obj" not in found:
                return {"failed": found}
            scope[kind] = found["moref"]
    return scope


def _hosts_in(si: Any, scope: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], Any]:
    rows, raw = collect_hosts(si)
    parents = {r["moref"]: moref(r.get("parent")) for r in raw.rows}
    hosts = {
        h["moref"]: h
        for h in rows
        if scope.get("host", h["moref"]) == h["moref"]
        and scope.get("cluster", parents[h["moref"]]) == parents[h["moref"]]
    }
    return hosts, raw


def _running_vms(
    rows: list[dict[str, Any]], hosts: dict[str, dict[str, Any]], scoped: bool
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """VMs that can be sampled, and gaps for those whose state is unknown."""
    vms, gaps = [], []
    for r in rows:
        ref, power = moref(r.get("runtime.host")), enum_str(r.get("runtime.powerState"))
        elsewhere = scoped and ref is not None and ref not in hosts
        if r.get("config.template") or elsewhere or power in ("poweredOff", "suspended"):
            continue
        host = hosts.get(ref or "", {})
        row = {
            "name": r.get("name"),
            "moref": r["moref"],
            "_obj": r["_obj"],
            "vcpu": r.get("config.hardware.numCPU"),
            "host": host.get("name"),
        }
        if power == "poweredOn" and host.get("connection_state") == "connected":
            vms.append(row)
        else:
            gaps.append(_gap(row, "Its host or power state is unknown or unreachable."))
    return vms, gaps


def _contention(
    si: Any, key: str, cluster: str | None, host: str | None, minutes: int, max_problems: int
) -> dict[str, Any]:
    scope = _scope(si, key, cluster=cluster, host=host)
    if "failed" in scope:
        return dict(scope["failed"])
    hosts, raw_hosts = _hosts_in(si, scope)
    live = [h for h in hosts.values() if h["connection_state"] == "connected"]
    gaps: list[dict[str, Any]] = [
        _gap(h, f"Host is {h['connection_state'] or 'in unknown state'}.")
        for h in hosts.values()
        if h["connection_state"] != "connected"
    ]
    if not hosts:
        gaps.append({"item": "hosts", "reason": "No hosts are visible in this scope."})
    raw_vms = retrieve(si, vim.VirtualMachine, VM_PERF_PROPS)
    vms, unknown = _running_vms(raw_vms.rows, hosts, bool(scope))
    vm_rows, vm_gaps = _scan(si, vms, "vm", minutes)
    host_rows, host_gaps = _scan(si, live, "host", minutes)
    gaps += unknown + vm_gaps + host_gaps
    problems = sort_problems(P.analyze_performance(vm_rows + host_rows))
    partial = partial_note(raw_hosts, raw_vms)
    status = "contention_found" if problems else "no_contention_found"
    out: dict[str, Any] = {
        "status": "incomplete" if gaps or partial else status,
        "minutes": minutes,
        "interval": P.REALTIME.describe(),
        "checked": {"vms": len(vm_rows), "hosts": len(host_rows)},
        "problems": problems[:max_problems],
        "highest_cpu_ready": _highest(vm_rows, "cpu_ready_pct"),
        "highest_disk_latency": _highest(vm_rows, "disk_read_latency_ms", "disk_write_latency_ms"),
    }
    if len(problems) > max_problems:
        out["problems_truncated"] = len(problems) - max_problems
    return out | gap_note(gaps) | partial


def register_performance_tools(ctx: ToolContext) -> None:
    @ctx.gate.tool(ctx.mcp, required=Mode.READ)
    async def get_performance(
        entity: Annotated[str, Field(description="Name or moref (vm-123, host-45).")],
        entity_type: Annotated[
            Literal["vm", "host"], Field(description="What 'entity' is.")
        ] = "vm",
        hours: Annotated[
            float, Field(gt=0, le=8760, description="Window length. Up to 1 = real-time data.")
        ] = 1,
        end_hours_ago: Annotated[
            float, Field(ge=0, le=8760, description="End the window this many hours ago.")
        ] = 0,
        vcenter: VCenterParam = None,
    ) -> dict[str, Any]:
        """CPU, memory and disk performance of one VM or host, in readable units.

        VM: CPU ready, co-stop and limit % (computed per vCPU), CPU and memory
        latency %, balloon/swap, and the worst virtual disk's read/write latency.
        Host: CPU/memory %, swap, and device vs kernel disk latency.

        Each metric has avg, max (with its time), latest and sample count.
        ``interval`` gives the sample length and statistics level used. Longer
        windows use coarser rollups, which flatten short spikes. Counters that
        were not collected are under ``unavailable``: unknown, not zero. A disk for
        which vCenter returns no data series at all cannot be detected.
        cpu_latency_pct can be high without contention (power management,
        hyper-threading), so it is never flagged by itself.
        """

        key = cache_key(ctx, vcenter)
        return await soap_call(  # type: ignore[no-any-return]
            ctx,
            vcenter,
            lambda si: _performance(si, key, entity_type, entity, hours, end_hours_ago),
        )

    @ctx.gate.tool(ctx.mcp, required=Mode.READ)
    async def find_contention(
        vcenter: VCenterParam = None,
        cluster: Annotated[str | None, Field(description="Cluster name or moref.")] = None,
        host: Annotated[str | None, Field(description="Host name or moref.")] = None,
        minutes: Annotated[
            int, Field(ge=5, le=60, description="How far back to average real-time data.")
        ] = 15,
        max_problems: Annotated[int, Field(ge=1, le=200)] = 40,
    ) -> dict[str, Any]:
        """Who is short of CPU, memory or disk right now? Start here for "VMs are slow".

        Averages real-time data for every powered-on VM and connected host in
        scope and lists those over a threshold: CPU ready, co-stop, CPU limits,
        ballooning, swapping, disk latency, host CPU/memory. Each problem names
        its ``rule``. Also shows the highest CPU-ready and disk-latency VMs even
        when they are under the thresholds.

        ``no_contention_found`` means everything in scope returned data.
        ``incomplete`` means something did not: see ``unavailable`` / ``partial``.
        One limit: a disk for which vCenter returns no data series at all cannot be
        detected, so its latency is missing without a note.
        Real-time data covers the last hour only; use get_performance for history.
        """

        key = cache_key(ctx, vcenter)
        return await soap_call(  # type: ignore[no-any-return]
            ctx, vcenter, lambda si: _contention(si, key, cluster, host, minutes, max_problems)
        )


__all__ = ["register_performance_tools"]
