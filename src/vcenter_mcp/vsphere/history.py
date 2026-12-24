"""Alarms, events and tasks.

Event/task history semantics the model must not get wrong (research report):
  * History is retention-limited. ``oldest_event_available`` bounds every
    "that never happened" claim.
  * Queries always carry a time window (unbounded collectors scan the DB).
  * Some event types carry no username (e.g. some clone events).
  * Collectors are destroyed after use (vCenter caps collectors per session).

The collector's ``latestPage`` after ``SetCollectorPageSize(n)`` holds the n
newest matches; ``ReadPreviousEvents`` after ``ResetCollector`` returns what is
older than that page, so one probe tells us whether the result was truncated.
"""

from __future__ import annotations

import contextlib
import threading
import time
from datetime import UTC, datetime, timedelta
from typing import Any

from pyVmomi import vim

from .collect import Retrieved, fault_message, iso, moref, names_for, retrieve_objects
from .inventory import untrusted

_ENTITY_ARGS = ("vm", "host", "datastore", "computeResource", "net", "dvs", "datacenter")


def _type_name(obj: Any) -> str:
    name = type(obj).__name__
    return name.rsplit(".", 1)[-1]


def event_row(ev: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "key": getattr(ev, "key", None),
        "time": iso(getattr(ev, "createdTime", None)),
        "type": _type_name(ev),
        "user": getattr(ev, "userName", None) or None,
        "chain_id": getattr(ev, "chainId", None),
    }
    type_id = getattr(ev, "eventTypeId", None)
    if type_id:
        row["event_type_id"] = type_id
    severity = getattr(ev, "severity", None)
    if severity:
        row["severity"] = str(severity)
    for arg in _ENTITY_ARGS:
        val = getattr(ev, arg, None)
        if val is not None and getattr(val, "name", None):
            row[arg] = untrusted(val.name)
            ref = None
            for attr in (arg, "vm", "host", "datastore", "computeResource"):
                ref = moref(getattr(val, attr, None))
                if ref:
                    break
            if ref:
                row[f"{arg}_moref"] = ref
    row["message_untrusted"] = untrusted(getattr(ev, "fullFormattedMessage", None))
    return {k: v for k, v in row.items() if v is not None}


def task_row(info: Any, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    start = getattr(info, "startTime", None)
    end = getattr(info, "completeTime", None)
    duration = None
    if isinstance(start, datetime):
        duration = round(((end or now) - start).total_seconds())
    reason = getattr(info, "reason", None)
    user = getattr(reason, "userName", None)
    row = {
        "key": getattr(info, "key", None),
        "task": getattr(info, "descriptionId", None) or getattr(info, "name", None),
        "entity": untrusted(getattr(info, "entityName", None)),
        "entity_moref": moref(getattr(info, "entity", None)),
        "state": str(getattr(info, "state", "")) or None,
        "progress": getattr(info, "progress", None),
        "user": user,
        "initiator": _type_name(reason) if reason is not None and not user else None,
        "queued": iso(getattr(info, "queueTime", None)),
        "started": iso(start),
        "completed": iso(end),
        "duration_s": duration,
        "error": fault_message(getattr(info, "error", None)),
    }
    return {k: v for k, v in row.items() if v is not None}


def _window(hours: float, end: datetime | None) -> tuple[datetime, datetime]:
    end = end or datetime.now(UTC)
    return end - timedelta(hours=hours), end


def query_events(
    si: Any,
    *,
    hours: float,
    end: datetime | None = None,
    entity: Any = None,
    recursion: str = "all",
    categories: list[str] | None = None,
    event_type_ids: list[str] | None = None,
    users: list[str] | None = None,
    max_events: int = 200,
) -> dict[str, Any]:
    begin, end = _window(hours, end)
    spec = vim.event.EventFilterSpec(
        time=vim.event.EventFilterSpec.ByTime(beginTime=begin, endTime=end)
    )
    if entity is not None:
        spec.entity = vim.event.EventFilterSpec.ByEntity(entity=entity, recursion=recursion)
    if categories:
        spec.category = categories
    if event_type_ids:
        spec.eventTypeId = event_type_ids
    if users:
        spec.userName = vim.event.EventFilterSpec.ByUsername(systemUser=False, userList=users)
    collector = si.content.eventManager.CreateCollectorForEvents(filter=spec)
    try:
        collector.SetCollectorPageSize(max(1, min(1000, max_events)))
        page = list(collector.latestPage or [])
        collector.ResetCollector()
        older = collector.ReadPreviousEvents(1) or []
    finally:
        with contextlib.suppress(Exception):
            collector.DestroyCollector()
    page.sort(
        key=lambda e: getattr(e, "createdTime", None) or datetime.min.replace(tzinfo=UTC),
        reverse=True,
    )
    rows = [event_row(e) for e in page]
    return {
        "window": {"begin": iso(begin), "end": iso(end)},
        "events": rows,
        "truncated": bool(older),
        "username_missing": sum(1 for r in rows if not r.get("user")),
    }


def count_events(
    si: Any, *, hours: float, categories: list[str], cap: int = 1000
) -> dict[str, Any]:
    """Count events by type in a window (for the health summary's context)."""
    got = query_events(si, hours=hours, categories=categories, max_events=cap)
    by_type: dict[str, int] = {}
    for r in got["events"]:
        key = r.get("event_type_id") or r["type"]
        by_type[key] = by_type.get(key, 0) + 1
    top = sorted(by_type.items(), key=lambda kv: kv[1], reverse=True)[:8]
    return {"count": len(got["events"]), "capped": got["truncated"], "top_types": dict(top)}


_OLDEST: dict[str, tuple[float, str | None]] = {}
_OLDEST_LOCK = threading.Lock()


def oldest_event_available(si: Any, cache_key: str, ttl: float = 900) -> str | None:
    """Timestamp of the oldest event vCenter still retains (cached ~15 min)."""
    now = time.monotonic()
    with _OLDEST_LOCK:
        hit = _OLDEST.get(cache_key)
        if hit and now - hit[0] < ttl:
            return hit[1]
    value: str | None = None
    collector = si.content.eventManager.CreateCollectorForEvents(filter=vim.event.EventFilterSpec())
    try:
        collector.RewindCollector()
        first = collector.ReadNextEvents(1) or []
        if first:
            value = iso(getattr(first[0], "createdTime", None))
    finally:
        with contextlib.suppress(Exception):
            collector.DestroyCollector()
    with _OLDEST_LOCK:
        _OLDEST[cache_key] = (now, value)
    return value


def query_tasks(
    si: Any,
    *,
    hours: float,
    end: datetime | None = None,
    entity: Any = None,
    states: list[str] | None = None,
    max_tasks: int = 100,
) -> dict[str, Any]:
    begin, end = _window(hours, end)
    spec = vim.TaskFilterSpec(
        time=vim.TaskFilterSpec.ByTime(timeType="startedTime", beginTime=begin, endTime=end)
    )
    if entity is not None:
        spec.entity = vim.TaskFilterSpec.ByEntity(entity=entity, recursion="all")
    if states:
        spec.state = list(states)  # type: ignore[arg-type]
    collector = si.content.taskManager.CreateCollectorForTasks(filter=spec)
    try:
        collector.SetCollectorPageSize(max(1, min(1000, max_tasks)))
        page = list(collector.latestPage or [])
        collector.ResetCollector()
        older = collector.ReadPreviousTasks(1) or []
    finally:
        with contextlib.suppress(Exception):
            collector.DestroyCollector()
    now = datetime.now(UTC)
    page.sort(
        key=lambda t: getattr(t, "queueTime", None) or datetime.min.replace(tzinfo=UTC),
        reverse=True,
    )
    return {
        "window": {"begin": iso(begin), "end": iso(end)},
        "tasks": [task_row(t, now) for t in page],
        "truncated": bool(older),
    }


def running_tasks(si: Any) -> list[dict[str, Any]]:
    """Tasks currently queued/running (TaskManager.recentTask)."""
    recent = si.content.taskManager.recentTask or []
    got = retrieve_objects(si, recent, ["info"])
    now = datetime.now(UTC)
    rows = [task_row(r["info"], now) for r in got.rows if r.get("info") is not None]
    return [r for r in rows if r.get("state") in ("queued", "running")]


def triggered_alarms(si: Any) -> tuple[list[dict[str, Any]], Retrieved]:
    """All triggered alarms in the inventory (rootFolder.triggeredAlarmState).

    Also returns the raw read, so callers can flag a withheld alarm list as
    partial instead of reporting "no alarms".
    """
    root = si.content.rootFolder
    got = retrieve_objects(si, [root], ["triggeredAlarmState"])
    if not got.rows:
        got.missing.append(
            {"moref": moref(root) or "?", "path": "triggeredAlarmState", "fault": "NotReturned"}
        )
    states = (got.rows[0].get("triggeredAlarmState") if got.rows else None) or []
    alarm_objs = [s.alarm for s in states]
    alarm_names: dict[str, Any] = {}
    if alarm_objs:
        info = retrieve_objects(si, alarm_objs, ["info.name"])
        alarm_names = {r["moref"]: r.get("info.name") for r in info.rows}
    entity_names = names_for(si, [s.entity for s in states])
    rows = []
    for s in states:
        ent = s.entity
        rows.append(
            {
                "alarm": alarm_names.get(str(moref(s.alarm) or ""), moref(s.alarm)),
                "alarm_moref": moref(s.alarm),
                "status": str(s.overallStatus),
                "entity": untrusted(entity_names.get(moref(ent) or "")),
                "entity_moref": moref(ent),
                "entity_type": _type_name(ent),
                "time": iso(s.time),
                "acknowledged": bool(s.acknowledged),
                "acknowledged_by": getattr(s, "acknowledgedByUser", None),
            }
        )
    order = {"red": 0, "yellow": 1}
    rows.sort(key=lambda r: (order.get(str(r["status"]), 2), str(r["time"] or "")))
    return rows, got


__all__ = [
    "count_events",
    "event_row",
    "oldest_event_available",
    "query_events",
    "query_tasks",
    "running_tasks",
    "task_row",
    "triggered_alarms",
]
