"""Shared plumbing for tool modules: context, client resolution, shaping."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Annotated, Any

from mcp.server.fastmcp import FastMCP
from node804_mcp_toolkit import ModeGate, Pagination, TlsConfig, filter_by_pattern, paginate
from pydantic import Field

from ..client import ResolveError, VCenterClient, VCenterError, get_client

VCenterParam = Annotated[
    str | None,
    Field(
        default=None,
        description=(
            "Configured vCenter to target. Optional with one vCenter; REQUIRED when "
            "several are configured (see list_vcenters)."
        ),
    ),
]


@dataclass(frozen=True)
class ToolContext:
    mcp: FastMCP
    gate: ModeGate
    tls: TlsConfig
    audit_sink: Any = None

    def resolve(self, vcenter: str | None) -> VCenterClient | dict[str, Any]:
        result = get_client(vcenter, tls=self.tls)
        if isinstance(result, ResolveError):
            return {"error": result.message}
        return result


async def run_blocking[T](fn: Callable[..., T], *args: Any, **kwargs: Any) -> T:
    """Run synchronous pyVmomi / httpx work off the event loop."""
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, lambda: fn(*args, **kwargs))


async def soap_call(ctx: ToolContext, vcenter: str | None, fn: Callable[[Any], Any]) -> Any:
    """Resolve the client and run ``fn(si)``; return the result or ``{"error": ...}``."""
    client = ctx.resolve(vcenter)
    if isinstance(client, dict):
        return client
    try:
        return await run_blocking(client.soap, fn)
    except VCenterError as err:
        return {"error": err.message, "error_kind": err.kind}


async def client_call(
    ctx: ToolContext, vcenter: str | None, fn: Callable[[VCenterClient], Any]
) -> Any:
    """Like :func:`soap_call` but hands ``fn`` the client (for REST + SOAP mixes)."""
    client = ctx.resolve(vcenter)
    if isinstance(client, dict):
        return client
    try:
        return await run_blocking(fn, client)
    except VCenterError as err:
        return {"error": err.message, "error_kind": err.kind}


def cache_key(ctx: ToolContext, vcenter: str | None) -> str:
    """Name-cache key for the resolved vCenter."""
    client = ctx.resolve(vcenter)
    return client.target.name if not isinstance(client, dict) else "default"


def is_error(value: Any) -> bool:
    return isinstance(value, dict) and "error" in value


def strip_private(row: Mapping[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in row.items() if not k.startswith("_")}


def shape_rows(
    rows: Iterable[Mapping[str, Any]],
    *,
    default_fields: tuple[str, ...],
    verbose: bool = False,
    fields: list[str] | None = None,
    pattern: str | None = None,
    pagination: Pagination | None = None,
    name_field: str = "name",
) -> dict[str, Any]:
    """Pattern filter -> project -> drop None/empty -> paginate. Returns ``{total, count, items}``.

    ``name`` and ``moref`` are always kept so every row stays joinable.
    """
    clean = [strip_private(r) for r in rows]
    filtered = filter_by_pattern(clean, pattern, name_field=name_field)
    total = len(filtered)
    if fields is not None:
        keep: set[str] | None = set(fields) | {"name", "moref"}
    elif verbose:
        keep = None
    else:
        keep = set(default_fields) | {"name", "moref"}
    projected = []
    for item in filtered:
        row = {
            k: v for k, v in item.items() if (keep is None or k in keep) and v not in (None, [], {})
        }
        projected.append(row)
    page = paginate(projected, pagination.limit, pagination.offset) if pagination else projected
    out: dict[str, Any] = {"total": total, "count": len(page), "items": page}
    if pagination and total > pagination.offset + len(page):
        out["next_offset"] = pagination.offset + len(page)
    return out


def gap_note(gaps: list[dict[str, Any]], limit: int = 20) -> dict[str, Any]:
    """``unavailable`` items (capped) and their full count; empty when there are none."""
    return {"unavailable": gaps[:limit], "unavailable_count": len(gaps)} if gaps else {}


def partial_note(*retrieved: Any) -> dict[str, Any]:
    """``{"partial": True, "missing": [...]}`` when any walk hit permission gaps."""
    gaps = [r for r in retrieved if getattr(r, "partial", False)]
    if gaps:
        return {
            "partial": True,
            "missing": [m for r in gaps for m in r.problems()][:10],
            "partial_note": "Some objects/properties were withheld (usually NoPermission). "
            "This list is incomplete — do not treat absent items as non-existent.",
        }
    return {}


__all__ = [
    "ToolContext",
    "VCenterParam",
    "cache_key",
    "client_call",
    "gap_note",
    "is_error",
    "partial_note",
    "run_blocking",
    "shape_rows",
    "soap_call",
    "strip_private",
]
