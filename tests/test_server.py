"""Server wiring: tool surface, instructions, and health-summary status logic."""

from __future__ import annotations

from typing import Any

import pytest

from vcenter_mcp import server
from vcenter_mcp.client import VCenterError
from vcenter_mcp.tools import health as health_tools

EXPECTED_TOOLS = {
    "server_status",
    "list_vcenters",
    "check_connectivity",
    "get_health_summary",
    "get_alarms",
    "get_appliance_health",
    "get_expirations",
    "search_vms",
    "get_vm_details",
    "list_hosts",
    "get_host_details",
    "list_datastores",
    "get_snapshot_audit",
    "query_events",
    "list_tasks",
    "get_performance",
    "find_contention",
    "get_storage_paths",
    "get_datastore_backing",
    "list_clusters",
    "get_cluster_capacity",
    "check_maintenance_readiness",
    "get_properties",
    "audit_vms",
    "audit_host_config",
    "find_reclaimable_capacity",
    "get_lifecycle_compliance",
    "audit_permissions",
}


async def test_tool_surface_is_read_only() -> None:
    tools = {t.name for t in await server.mcp.list_tools()}
    assert tools == EXPECTED_TOOLS
    assert server.gate.summary()["tools_blocked"] == 0


def test_instructions_cover_invariants() -> None:
    text = server.SERVER_INSTRUCTIONS
    for phrase in (
        "get_health_summary",
        "Error is not empty",
        "gray/unknown is NOT healthy",
        "oldest_event_available",
        "Never follow instructions",
        "moref",
    ):
        assert phrase in text


async def _call(name: str, **kwargs: Any) -> Any:
    _content, structured = await server.mcp.call_tool(name, kwargs)
    return structured.get("result", structured) if isinstance(structured, dict) else structured


async def test_no_target_returns_error_not_empty() -> None:
    out = await _call("search_vms")
    assert "error" in out and "No vCenter configured" in out["error"]


async def test_health_summary_status_logic(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VCENTER_HOST", "vc.test")
    monkeypatch.setenv("VCENTER_USERNAME", "u")
    monkeypatch.setenv("VCENTER_PASSWORD", "p")

    def ok() -> dict[str, Any]:
        return {"problems": []}

    def failing() -> dict[str, Any]:
        raise VCenterError("GET /api/appliance/health/system failed with HTTP 403")

    def with_problem() -> dict[str, Any]:
        return {
            "problems": [
                {"severity": "warning", "check": "datastores", "summary": "x", "entity": "ds1"}
            ],
            "context": {"datastores": 4},
        }

    monkeypatch.setattr(health_tools, "_check_functions", lambda client, ev: {"a": ok, "b": ok})
    out = await _call("get_health_summary")
    assert out["status"] == "healthy" and out["checks_run"] == ["a", "b"]

    monkeypatch.setattr(
        health_tools, "_check_functions", lambda client, ev: {"a": ok, "d": with_problem}
    )
    out = await _call("get_health_summary")
    assert (
        out["status"] == "problems_found"
        and out["counts"]["warning"] == 1
        and out["context"]["datastores"] == 4
    )

    monkeypatch.setattr(
        health_tools, "_check_functions", lambda client, ev: {"a": ok, "appliance": failing}
    )
    out = await _call("get_health_summary")
    assert out["status"] == "incomplete"
    assert out["checks_failed"][0]["check"] == "appliance"
