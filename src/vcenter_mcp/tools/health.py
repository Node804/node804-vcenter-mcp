"""Health tools: get_health_summary (problems-only rollup), get_alarms,
get_appliance_health, get_expirations."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Annotated, Any

from node804_mcp_toolkit import Mode
from pydantic import Field
from pyVmomi import vim

from ..client import VCenterClient, VCenterError
from ..thresholds import TH
from ..vsphere import health as H
from ..vsphere.appliance import appliance_health
from ..vsphere.collect import iso, retrieve
from ..vsphere.expirations import host_certificates, licenses, vcenter_certificates
from ..vsphere.history import count_events, triggered_alarms
from ..vsphere.inventory import DATASTORE_PROPS, collect_clusters, collect_hosts, datastore_row
from ..vsphere.snapshots import collect_snapshots
from ._common import ToolContext, VCenterParam, client_call, partial_note, run_blocking


def _cluster_rows(raw: Any) -> list[dict[str, Any]]:
    rows = []
    for r in raw.rows:
        das = getattr(r.get("configurationEx"), "dasConfig", None)
        rows.append(
            {
                "name": r.get("name"),
                "moref": r.get("moref"),
                "host_count": len(r.get("host") or []),
                "ha_enabled": getattr(das, "enabled", None),
                "admission_control": getattr(das, "admissionControlEnabled", None),
                "status": str(r.get("overallStatus") or "") or None,
                "config_issues": [
                    str(getattr(i, "fullFormattedMessage", "") or "")[:200]
                    for i in (r.get("configIssue") or [])
                ][:5],
            }
        )
    return rows


def _soap_or_unavailable[T](
    client: VCenterClient, fn: Callable[[Any], T], item: str, empty: T
) -> tuple[T, list[dict[str, str]]]:
    """Run ``fn``; a permission refusal becomes an ``unavailable`` entry.

    Lets one denied read (e.g. Global.Licenses, which the built-in Read-only role
    lacks) leave the others standing. Any other failure still raises.
    """
    try:
        return client.soap(fn), []
    except VCenterError as err:
        if err.kind != "permission":
            raise
        return empty, [{"item": item, "reason": err.message}]


def _all_certificates(client: VCenterClient) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """vCenter and ESXi host certificates, plus whatever could not be read."""
    vc_items, vc_unavail = vcenter_certificates(client)
    empty: tuple[list[dict[str, Any]], list[dict[str, str]]] = ([], [])
    (host_items, host_unavail), denied = _soap_or_unavailable(
        client, host_certificates, "host_certificates", empty
    )
    return vc_items + host_items, vc_unavail + host_unavail + denied


def _check_functions(  # noqa: C901
    client: VCenterClient, include_events: bool
) -> dict[str, Callable[[], dict[str, Any]]]:
    """Each check returns ``{"problems": [...], "partial": {...}?, "context": {...}?}``."""

    def alarms() -> dict[str, Any]:
        rows, raw = client.soap(triggered_alarms)
        return {
            "problems": H.analyze_alarms(rows),
            "partial": partial_note(raw),
            "context": {"triggered_alarms": len(rows)},
        }

    def hosts() -> dict[str, Any]:
        rows, raw = client.soap(collect_hosts)
        out: dict[str, Any] = {
            "problems": H.analyze_hosts(rows),
            "partial": partial_note(raw),
            "context": {"hosts": len(rows)},
        }
        if not rows:
            out["unavailable"] = [
                {
                    "item": "hosts",
                    "reason": "No hosts are visible. The service account's role is probably "
                    "assigned below the root or without 'propagate'.",
                }
            ]
        return out

    def clusters() -> dict[str, Any]:
        raw = client.soap(collect_clusters)
        return {"problems": H.analyze_clusters(_cluster_rows(raw)), "partial": partial_note(raw)}

    def datastores() -> dict[str, Any]:
        raw = client.soap(lambda si: retrieve(si, vim.Datastore, DATASTORE_PROPS))
        rows = [datastore_row(r) for r in raw.rows]
        return {
            "problems": H.analyze_datastores(rows),
            "partial": partial_note(raw),
            "context": {"datastores": len(rows)},
        }

    def snapshots() -> dict[str, Any]:
        rows, raw = client.soap(collect_snapshots)
        return {
            "problems": H.analyze_snapshots(rows),
            "partial": partial_note(raw),
            "context": {
                "vms": len(raw.rows),
                "vms_with_snapshots": sum(1 for r in rows if r["snapshot_count"]),
            },
        }

    def appliance() -> dict[str, Any]:
        app = appliance_health(client)
        out: dict[str, Any] = {"problems": H.analyze_appliance(app)}
        version = (app.get("version") or {}).get("version")
        out["problems"] += H.analyze_version(version)
        if app.get("unavailable"):
            out["unavailable"] = app["unavailable"]
        return out

    def certificates() -> dict[str, Any]:
        items, unavailable = _all_certificates(client)
        out: dict[str, Any] = {
            "problems": H.analyze_certificates(items),
            "context": {"certificates_checked": len(items)},
        }
        if unavailable:
            out["unavailable"] = unavailable
        return out

    def license_check() -> dict[str, Any]:
        rows = client.soap(licenses)
        return {"problems": H.analyze_licenses(rows), "context": {"licenses": len(rows)}}

    checks: dict[str, Callable[[], dict[str, Any]]] = {
        "alarms": alarms,
        "hosts": hosts,
        "clusters": clusters,
        "datastores": datastores,
        "snapshots": snapshots,
        "appliance": appliance,
        "certificates": certificates,
        "licenses": license_check,
    }
    if include_events:

        def events() -> dict[str, Any]:
            got = client.soap(
                lambda si: count_events(si, hours=TH.event_window_hours, categories=["error"])
            )
            return {"problems": [], "context": {f"error_events_{TH.event_window_hours:g}h": got}}

        checks["events"] = events
    return checks


async def _run_check(
    name: str, fn: Callable[[], dict[str, Any]]
) -> tuple[str, dict[str, Any] | None, str | None]:
    try:
        return name, await run_blocking(fn), None
    except VCenterError as err:
        return name, None, err.message
    except Exception as exc:  # a bug in one check must not sink the rollup
        return name, None, f"{exc.__class__.__name__}: check failed internally"


def register_health_tools(ctx: ToolContext) -> None:  # noqa: C901, PLR0915
    @ctx.gate.tool(ctx.mcp, required=Mode.READ)
    async def get_health_summary(  # noqa: C901, PLR0912
        vcenter: VCenterParam = None,
        include_info: Annotated[
            bool, Field(description="Also list info-level items (e.g. hosts in maintenance).")
        ] = False,
        include_events: Annotated[
            bool, Field(description="Count error events in the last 24 h for context.")
        ] = True,
        max_problems: Annotated[
            int, Field(ge=1, le=200, description="Cap on problems returned.")
        ] = 40,
    ) -> dict[str, Any]:
        """CALL FIRST for "is vSphere healthy?" / the morning check. Problems only.

        Runs, in parallel: unacknowledged triggered alarms; host connection /
        maintenance / reboot-needed / config issues; cluster HA disabled / red;
        datastore free % and thin overcommit; old snapshots and VMs needing
        consolidation; VCSA appliance health colours, stopped services and
        file-based backup; vCenter + ESXi certificate expiry; license expiry /
        evaluation; vCenter version past End of General Support.

        Healthy checks are omitted. ``status`` is "healthy" only when every
        check ran and everything could be read; otherwise it is "incomplete" —
        see ``checks_failed``, ``partial`` and ``unavailable`` for what is unknown. Each problem names the ``rule`` (threshold + source)
        and the ``next`` tool for detail.
        """
        client = ctx.resolve(vcenter)
        if isinstance(client, dict):
            return client
        checks = _check_functions(client, include_events)
        results = await asyncio.gather(*(_run_check(n, f) for n, f in checks.items()))

        problems: list[dict[str, Any]] = []
        context: dict[str, Any] = {}
        checks_failed: list[dict[str, Any]] = []
        partial: list[dict[str, Any]] = []
        unavailable: list[dict[str, Any]] = []
        ran: list[str] = []
        for name, res, err in results:
            if err is not None or res is None:
                checks_failed.append({"check": name, "error": err})
                continue
            ran.append(name)
            problems.extend(res.get("problems") or [])
            context.update(res.get("context") or {})
            if res.get("partial"):
                partial.append({"check": name, **res["partial"]})
            if res.get("unavailable"):
                unavailable.extend({"check": name, **u} for u in res["unavailable"])

        if not include_info:
            problems = [p for p in problems if p["severity"] != "info"]
        problems = H.sort_problems(problems)
        counts = {
            s: sum(1 for p in problems if p["severity"] == s)
            for s in ("critical", "warning", "info")
        }
        if checks_failed or partial or unavailable:
            status = "incomplete"
        elif problems:
            status = "problems_found"
        else:
            status = "healthy"
        out: dict[str, Any] = {
            "vcenter": client.target.name,
            "generated": iso(datetime.now(UTC)),
            "status": status,
            "counts": counts,
            "problems": problems[:max_problems],
            "checks_run": ran,
            "context": context,
        }
        if len(problems) > max_problems:
            out["problems_truncated"] = len(problems) - max_problems
        if checks_failed:
            out["checks_failed"] = checks_failed
        if partial:
            out["partial"] = partial
        if unavailable:
            out["unavailable"] = unavailable[:20]
        return out

    @ctx.gate.tool(ctx.mcp, required=Mode.READ)
    async def get_alarms(
        vcenter: VCenterParam = None,
        include_acknowledged: Annotated[
            bool, Field(description="Include acknowledged alarms.")
        ] = False,
        status: Annotated[str | None, Field(description="Filter: 'red' or 'yellow'.")] = None,
    ) -> dict[str, Any]:
        """Triggered alarms across the inventory: alarm name, status, entity, since, acknowledged.

        Red first. Some alarms are known to stay triggered after the condition
        clears (e.g. certain HA and certificate alarms) — confirm against the
        entity's current state before treating one as a live outage.
        """

        async def fetch(c: VCenterClient) -> Any:
            return await run_blocking(c.soap, triggered_alarms)

        client = ctx.resolve(vcenter)
        if isinstance(client, dict):
            return client
        try:
            rows, raw = await fetch(client)
        except VCenterError as err:
            return {"error": err.message}
        if not include_acknowledged:
            rows = [r for r in rows if not r["acknowledged"]]
        if status:
            rows = [r for r in rows if r["status"] == status.lower()]
        return {
            "count": len(rows),
            "items": [{k: v for k, v in r.items() if v not in (None, False)} for r in rows],
            **partial_note(raw),
        }

    @ctx.gate.tool(ctx.mcp, required=Mode.READ)
    async def get_appliance_health(vcenter: VCenterParam = None) -> dict[str, Any]:
        """VCSA appliance: subsystem health colours, services not running, file-based
        backup schedule and last job, version, time sync and NTP.

        Colours: green OK, yellow warning, orange/red unhealthy, gray = unknown
        (NOT healthy). Storage health is a colour only — per-partition usage
        needs SSH ('df -h'). Items under 'unavailable' could not be read; they
        are not "fine".
        """
        return await client_call(ctx, vcenter, appliance_health)  # type: ignore[no-any-return]

    @ctx.gate.tool(ctx.mcp, required=Mode.READ)
    async def get_expirations(
        vcenter: VCenterParam = None,
        within_days: Annotated[
            int | None, Field(ge=1, le=3650, description="Only items expiring within N days.")
        ] = None,
    ) -> dict[str, Any]:
        """Certificates (Machine SSL, STS signing, trusted roots, ESXi hosts) and
        licenses (masked keys, edition, used/total, expiry, assignments) with days left.

        The STS signing certificate can expire with no alarm and breaks all
        logins; an expired license disconnects hosts. Items under 'unavailable'
        could not be read and are NOT known-good.
        """

        def gather(c: VCenterClient) -> dict[str, Any]:
            cert_items, unavailable = _all_certificates(c)
            no_licenses: list[dict[str, Any]] = []
            lic, denied = _soap_or_unavailable(c, licenses, "licenses", no_licenses)
            unavailable += denied
            certs = sorted(
                cert_items,
                key=lambda i: (i.get("days_left") is None, i.get("days_left") or 0),
            )
            if within_days is not None:
                certs = [
                    i
                    for i in certs
                    if i.get("days_left") is not None and i["days_left"] <= within_days
                ]
                lic = [
                    i
                    for i in lic
                    if i.get("days_left") is not None and i["days_left"] <= within_days
                ]
            return {
                "certificates": certs,
                "licenses": lic,
                "unavailable": unavailable or None,
            }

        return await client_call(ctx, vcenter, gather)  # type: ignore[no-any-return]


__all__ = ["register_health_tools"]
