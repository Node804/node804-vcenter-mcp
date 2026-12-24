"""Bulk property retrieval and value conversion.

All inventory reads go through ContainerView + ``RetrievePropertiesEx`` with an
explicit, narrow property set and ``maxObjects`` paging — VMware measured
fetching only the needed properties as ~114x faster than per-object access.
Views are destroyed after use.

``missingSet`` entries (typically ``NoPermission`` on part of the inventory) are
collected rather than dropped, so tools can flag ``partial`` results instead of
presenting a permission gap as "nothing there".
"""

from __future__ import annotations

import contextlib
import os
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from pyVmomi import vim, vmodl

PC = vmodl.query.PropertyCollector


def _page_size() -> int:
    try:
        return max(10, min(1000, int(os.environ.get("VCENTER_PC_PAGE_SIZE", "250"))))
    except ValueError:
        return 250


@dataclass
class Retrieved:
    """Rows from one property-collector walk plus any per-object faults."""

    rows: list[dict[str, Any]] = field(default_factory=list)
    missing: list[dict[str, str]] = field(default_factory=list)

    @property
    def partial(self) -> bool:
        """True when some properties were withheld for a non-benign reason (e.g. NoPermission).

        Properties that are simply unset on an object (a nested path under an
        unset parent, or an object deleted mid-walk) are not a partial result.
        """
        return any(m["fault"] not in BENIGN_FAULTS for m in self.missing)

    def problems(self, limit: int = 10) -> list[dict[str, str]]:
        return [m for m in self.missing if m["fault"] not in BENIGN_FAULTS][:limit]


BENIGN_FAULTS = frozenset({"InvalidProperty", "ManagedObjectNotFound", "NotFound"})


def moref(obj: Any) -> str | None:
    """Managed-object ID (``vm-123``) for a pyVmomi stub, or None."""
    if obj is None:
        return None
    mo_id = getattr(obj, "_moId", None)
    return str(mo_id) if mo_id is not None else None


def _consume(result: Any, out: Retrieved) -> None:
    for oc in getattr(result, "objects", None) or []:
        row: dict[str, Any] = {"_obj": oc.obj, "moref": moref(oc.obj)}
        for prop in oc.propSet or []:
            row[prop.name] = prop.val
        for miss in getattr(oc, "missingSet", None) or []:
            fault = getattr(miss, "fault", None)
            out.missing.append(
                {
                    "moref": moref(oc.obj) or "?",
                    "path": str(getattr(miss, "path", "")),
                    "fault": fault.__class__.__name__.rsplit(".", 1)[-1]
                    if fault is not None
                    else "unknown",
                }
            )
        out.rows.append(row)


def _drain(pc: Any, specs: list[Any], out: Retrieved) -> None:
    options = PC.RetrieveOptions(maxObjects=_page_size())
    result = pc.RetrievePropertiesEx(specs, options)
    while result is not None:
        _consume(result, out)
        token = getattr(result, "token", None)
        if not token:
            break
        result = pc.ContinueRetrievePropertiesEx(token)


def retrieve(
    si: Any,
    obj_type: Any,
    props: Sequence[str],
    *,
    root: Any = None,
) -> Retrieved:
    """Retrieve ``props`` for every object of ``obj_type`` under ``root`` (default: rootFolder)."""
    content = si.content
    view = content.viewManager.CreateContainerView(
        container=root or content.rootFolder, type=[obj_type], recursive=True
    )
    out = Retrieved()
    try:
        traversal = PC.TraversalSpec(
            name="traverseEntities", path="view", skip=False, type=vim.view.ContainerView
        )
        obj_spec = PC.ObjectSpec(obj=view, skip=True, selectSet=[traversal])
        prop_spec = PC.PropertySpec(type=obj_type, pathSet=list(props), all=False)
        spec = PC.FilterSpec(objectSet=[obj_spec], propSet=[prop_spec])
        _drain(content.propertyCollector, [spec], out)
    finally:
        with contextlib.suppress(Exception):
            view.Destroy()
    return out


def retrieve_objects(si: Any, objs: Iterable[Any], props: Sequence[str]) -> Retrieved:
    """Retrieve ``props`` for an explicit list of objects (grouped by concrete type)."""
    by_type: dict[Any, list[Any]] = defaultdict(list)
    seen: set[str] = set()
    for obj in objs:
        key = moref(obj)
        if obj is None or key is None or key in seen:
            continue
        seen.add(key)
        by_type[type(obj)].append(obj)
    out = Retrieved()
    if not by_type:
        return out
    specs = []
    for obj_type, members in by_type.items():
        specs.append(
            PC.FilterSpec(
                objectSet=[PC.ObjectSpec(obj=o, skip=False) for o in members],
                propSet=[PC.PropertySpec(type=obj_type, pathSet=list(props), all=False)],
            )
        )
    _drain(si.content.propertyCollector, specs, out)
    return out


def names_for(si: Any, objs: Iterable[Any]) -> dict[str, str]:
    """Batch-resolve ``moref -> name`` for any managed entities (one round trip)."""
    got = retrieve_objects(si, objs, ["name"])
    return {r["moref"]: r.get("name", "") for r in got.rows if r.get("moref")}


# --- Value conversion ---------------------------------------------------------


def iso(value: Any) -> str | None:
    """UTC ISO-8601 for a datetime (vCenter returns tz-aware UTC datetimes)."""
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return str(value.astimezone(UTC).isoformat()).replace("+00:00", "Z")


def age_days(value: Any, now: datetime | None = None) -> float | None:
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    now = now or datetime.now(UTC)
    return float(round((now - value).total_seconds() / 86400, 1))


def days_until(value: Any, now: datetime | None = None) -> float | None:
    d = age_days(value, now)
    return None if d is None else round(-d, 1)


def gib(num_bytes: Any) -> float | None:
    if num_bytes is None:
        return None
    try:
        return round(float(num_bytes) / (1024**3), 1)
    except (TypeError, ValueError):
        return None


def enum_str(value: Any) -> str | None:
    """pyVmomi enums are str subclasses; normalise to plain str."""
    return None if value is None else str(value)


def fault_message(fault: Any) -> str | None:
    if fault is None:
        return None
    msg = getattr(fault, "localizedMessage", None) or getattr(fault, "msg", None)
    return str(msg) if msg else fault.__class__.__name__


__all__ = [
    "Retrieved",
    "age_days",
    "days_until",
    "enum_str",
    "fault_message",
    "gib",
    "iso",
    "moref",
    "names_for",
    "retrieve",
    "retrieve_objects",
]
