"""vSphere Lifecycle Manager (vLCM) image compliance over REST.

Only the stored result of the last check is read; starting a new check is a task in
vCenter and is never done here. A cluster with no result is unknown, not compliant.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from ..client import VCenterClient, VCenterError
from ..thresholds import SOURCES, TH, Thresholds
from .audit import Audit, Rule, Rules
from .collect import age_days
from .expirations import _parse_rest_time

NOT_CHECKED = (
    "clusters and hosts that use baselines (Update Manager), which this API does not cover",
    "whether the image itself is current: only that the hosts match it",
    "firmware, unless the image includes a hardware support package",
)

_HOST_LISTS = ("non_compliant_hosts", "incompatible_hosts", "unavailable_hosts")


def lifecycle_rules(th: Thresholds = TH) -> Rules:
    days = f"{th.compliance_scan_max_days:g}"
    return {
        "incompatible": Rule("warning", "hosts can take the cluster's image"),
        "non_compliant": Rule("warning", "hosts match the cluster's image"),
        "old_scan": Rule("info", f"last check within {days} days ({SOURCES['compliance_scan']})"),
    }


def _read(client: VCenterClient, path: str) -> tuple[Any, str | None]:
    """``(value, reason it is missing)``. A lost connection or login is raised instead."""
    try:
        return client.rest_get(path), None
    except VCenterError as err:
        if err.kind not in ("http", "not_found"):
            raise
        return None, err.message


def _image_result(client: VCenterClient, cluster: dict[str, Any], audit: Audit) -> dict[str, Any]:
    """The last compliance result, or {} with a gap that says why there is none."""
    base = f"/api/esx/settings/clusters/{cluster['moref']}"
    state, reason = _read(client, f"{base}/enablement/software")
    enabled = state.get("enabled") if isinstance(state, dict) else None
    if enabled is not True:
        if enabled is False:
            reason = "Not managed with an image, so its compliance is not available here."
        audit.gap(cluster["name"], reason or "Whether it is managed with an image is unknown.")
        return {}
    result, reason = _read(client, f"{base}/software/compliance")
    if not isinstance(result, dict) or not result:
        why = reason or "vCenter returned no result."
        audit.gap(cluster["name"], f"No compliance result: {why} It may never have been checked.")
        return {}
    return result


def _judge(cluster: dict[str, Any], row: dict[str, Any], audit: Audit, th: Thresholds) -> None:
    status, name = row["status"], cluster["name"]
    if status not in ("COMPLIANT", "NON_COMPLIANT", "INCOMPATIBLE"):
        audit.gap(name, f"Its compliance status is {status or 'missing'}.")
    if row["unavailable_hosts"]:
        audit.gap(name, f"No result for {', '.join(row['unavailable_hosts'])}.")
    for check, key in (
        ("incompatible", "incompatible_hosts"),
        ("non_compliant", "non_compliant_hosts"),
    ):
        if row[key] or status == check.upper():
            audit.add(check, cluster, None, hosts=row[key], impact=row["impact"])
    if row["scan_age_days"] is None:
        audit.gap(name, "The time of its last check could not be read.")
    elif row["scan_age_days"] > th.compliance_scan_max_days:
        audit.add("old_scan", cluster, f"last checked {row['scan_age_days']:g} days ago")


def cluster_compliance(
    client: VCenterClient,
    cluster: dict[str, Any],
    host_names: dict[str, str],
    audit: Audit,
    now: datetime | None = None,
    th: Thresholds = TH,
) -> dict[str, Any]:
    """One cluster's row; findings and gaps go to ``audit``."""
    base = {"name": cluster["name"], "moref": cluster["moref"]}
    result = _image_result(client, cluster, audit)
    if not result:
        return {**base, "status": "unknown"}
    scanned = _parse_rest_time(result.get("scan_time"))
    row = {
        **base,
        "status": result.get("status"),
        "impact": result.get("impact"),
        "scan_time": result.get("scan_time"),
        "scan_age_days": age_days(scanned, now or datetime.now(UTC)),
        "compliant_hosts": len(result.get("compliant_hosts") or []),
        **{k: [host_names.get(h, h) for h in result.get(k) or []] for k in _HOST_LISTS},
    }
    _judge(cluster, row, audit, th)
    return {k: v for k, v in row.items() if v not in (None, [])}


__all__ = ["NOT_CHECKED", "cluster_compliance", "lifecycle_rules"]
