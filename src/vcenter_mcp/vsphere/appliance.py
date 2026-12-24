"""VCSA appliance health over the vSphere Automation REST API.

The API exposes subsystem health *colours* but not per-partition usage, so a
"/storage/log is 97% full" condition shows only as a storage colour. The
result always carries ``partition_detail_unavailable`` so the model knows to
fall back to SSH (``df -h``) rather than conclude the disks are fine.

Every endpoint is read independently: one failing (404 on an older build, 403
for a role without appliance privileges) is listed under ``unavailable`` and
the rest still return.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from ..client import VCenterClient, VCenterError

HEALTH_SUBSYSTEMS = (
    "system",
    "applmgmt",
    "database-storage",
    "load",
    "mem",
    "software-packages",
    "storage",
    "swap",
)

UNHEALTHY = frozenset({"orange", "red"})
NOT_GREEN = frozenset({"yellow", "orange", "red", "gray", "unknown"})


def _get(client: VCenterClient, path: str, unavailable: list[dict[str, str]], item: str) -> Any:
    try:
        return client.rest_get(path)
    except VCenterError as err:
        unavailable.append({"item": item, "reason": err.message})
        return None


def _backup_state(
    client: VCenterClient, unavailable: list[dict[str, str]], now: datetime
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    schedules = _get(
        client, "/api/appliance/recovery/backup/schedules", unavailable, "backup_schedules"
    )
    if schedules is not None:
        out["schedules_configured"] = len(schedules) if hasattr(schedules, "__len__") else None
    details = _get(client, "/api/appliance/recovery/backup/job/details", unavailable, "backup_jobs")
    if isinstance(details, dict) and details:
        jobs = []
        for job_id, d in details.items():
            if not isinstance(d, dict):
                continue
            jobs.append(
                {
                    "id": job_id,
                    "status": d.get("status"),
                    "end_time": d.get("end_time"),
                    "type": d.get("type"),
                }
            )
        jobs.sort(key=lambda j: str(j.get("end_time") or ""), reverse=True)
        if jobs:
            last = jobs[0]
            out["last_job"] = last
            end = last.get("end_time")
            if isinstance(end, str):
                try:
                    dt = datetime.fromisoformat(end.replace("Z", "+00:00"))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=UTC)
                    out["last_job_age_hours"] = round((now - dt).total_seconds() / 3600, 1)
                except ValueError:
                    pass
            out["recent_failures"] = sum(
                1 for j in jobs[:10] if str(j.get("status", "")).upper() == "FAILED"
            )
    elif details is not None:
        out["last_job"] = None
    return out


def appliance_health(client: VCenterClient, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    unavailable: list[dict[str, str]] = []
    health: dict[str, Any] = {}
    for sub in HEALTH_SUBSYSTEMS:
        value = _get(client, f"/api/appliance/health/{sub}", unavailable, f"health/{sub}")
        if value is not None:
            health[sub] = str(value).lower()

    services_raw = _get(client, "/api/vcenter/services", unavailable, "services")
    services_down = []
    service_count = None
    if isinstance(services_raw, dict):
        service_count = len(services_raw)
        for sid, svc in services_raw.items():
            if not isinstance(svc, dict):
                continue
            state = str(svc.get("state", "")).upper()
            startup = str(svc.get("startup_type", "")).upper()
            svc_health = str(svc.get("health", "")).upper()
            if (startup == "AUTOMATIC" and state != "STARTED") or svc_health in (
                "DEGRADED",
                "HEALTHY_WITH_WARNINGS",
            ):
                services_down.append(
                    {
                        "service": sid,
                        "state": state or None,
                        "startup": startup or None,
                        "health": svc_health or None,
                    }
                )

    version = _get(client, "/api/appliance/system/version", unavailable, "version")
    timesync = _get(client, "/api/appliance/timesync", unavailable, "timesync")
    ntp = _get(client, "/api/appliance/ntp", unavailable, "ntp")

    return {
        "health": health,
        "not_green": {k: v for k, v in health.items() if v in NOT_GREEN},
        "services_checked": service_count,
        "services_problem": services_down,
        "backup": _backup_state(client, unavailable, now),
        "version": {
            k: version.get(k) for k in ("version", "build", "releasedate", "type") if k in version
        }
        if isinstance(version, dict)
        else None,
        "time_sync": timesync,
        "ntp_servers": ntp,
        "partition_detail_unavailable": (
            "The REST API reports storage health as a colour only. For per-partition "
            "usage (/storage/log, /storage/seat, /storage/db) SSH to the VCSA and run "
            "'df -h' and 'df -i'."
        ),
        "unavailable": unavailable,
    }


__all__ = ["HEALTH_SUBSYSTEMS", "NOT_GREEN", "UNHEALTHY", "appliance_health"]
