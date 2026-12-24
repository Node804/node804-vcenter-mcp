"""Diagnostic tools: server_status, list_vcenters, check_connectivity."""

from __future__ import annotations

from typing import Any

from node804_mcp_toolkit import AuditSink, Mode, describe_tls
from pyVmomi import vim

from .. import __version__
from ..client import VCenterClient, VCenterError, cached_clients
from ..config.targets import is_multi_target, list_targets, skipped_targets
from ..thresholds import TH
from ..vsphere.collect import retrieve
from ..vsphere.inventory import NAME_CACHE
from ._common import ToolContext, VCenterParam, client_call


def probe_connectivity(client: VCenterClient) -> dict[str, Any]:
    """Login over SOAP and REST plus a privilege probe. Read-only; shared with the setup CLI."""

    def soap_part(si: Any) -> dict[str, Any]:
        about = si.content.about
        session = si.content.sessionManager.currentSession
        user = getattr(session, "userName", None)
        privileges: dict[str, Any] = {}
        try:
            res = si.content.authorizationManager.FetchUserPrivilegeOnEntities(
                entities=[si.content.rootFolder], userName=user
            )
            granted = {
                p.privId for ep in res or [] for p in (ep.privAvailability or []) if p.isGranted
            }
            privileges = {
                "count_at_root": len(granted),
                "system_view": "System.View" in granted,
                "system_read": "System.Read" in granted,
                "write_privileges_at_root": sorted(
                    p for p in granted if p.startswith(("VirtualMachine.", "Host.", "Datastore."))
                )[:10],
            }
        except Exception as exc:
            privileges = {"probe_error": exc.__class__.__name__}
        hosts = retrieve(si, vim.HostSystem, ["name"])
        vms = retrieve(si, vim.VirtualMachine, ["name"])
        out = {
            "product": about.fullName,
            "version": about.version,
            "build": about.build,
            "api_version": about.apiVersion,
            "instance_uuid": about.instanceUuid,
            "session_user": user,
            "privileges": privileges,
            "visible": {"hosts": len(hosts.rows), "vms": len(vms.rows)},
        }
        if not hosts.rows:
            out["warning"] = (
                "Login worked but no hosts are visible. The service account's role is "
                "probably assigned below the root or without 'propagate'."
            )
        return out

    result: dict[str, Any] = {"vcenter": client.target.name, "host": client.target.host}
    try:
        result["soap"] = {"ok": True, **client.soap(soap_part)}
    except VCenterError as err:
        result["soap"] = {"ok": False, "error": err.message, "error_kind": err.kind}
    try:
        version = client.rest_get("/api/appliance/system/version")
        result["rest"] = {"ok": True, "appliance_version": (version or {}).get("version")}
    except VCenterError as err:
        result["rest"] = {"ok": False, "error": err.message, "status": err.status}
    result["reachable"] = bool(result["soap"].get("ok"))
    if result["soap"].get("ok") and not result["rest"].get("ok"):
        result["note"] = (
            "SOAP works but REST failed: appliance health, services, backup and vCenter "
            "certificate checks will be unavailable."
        )
    return result


def register_status_tools(ctx: ToolContext, *, audit_sink: AuditSink) -> None:
    @ctx.gate.tool(ctx.mcp, required=Mode.READ)
    async def server_status() -> dict[str, Any]:
        """This MCP server's own posture: mode, tools, TLS, audit, targets, sessions, thresholds.

        Makes no network call. Use check_connectivity to test a vCenter.
        """
        summary = ctx.gate.summary()
        return {
            "version": __version__,
            "mode": summary["mode"],
            "tools_enabled": summary["tools_enabled"],
            "tools_blocked": summary["tools_blocked"],
            # Phase 1 ships read tools only; write tiers (standard/full) arrive in phase 4.
            "writes_available": False,
            "tls": describe_tls(ctx.tls),
            "audit": audit_sink.describe(),
            "multi_vcenter": is_multi_target(),
            "skipped_targets": skipped_targets() or None,
            "sessions": {name: c.status() for name, c in cached_clients().items()},
            "name_cache_age_s": {name: NAME_CACHE.age(name, "vm") for name in cached_clients()},
            "thresholds": TH.__dict__,
        }

    @ctx.gate.tool(ctx.mcp, required=Mode.READ)
    async def list_vcenters() -> dict[str, Any]:
        """Configured vCenter targets (no passwords). Use a name as the 'vcenter' parameter."""
        targets = list_targets()
        return {
            "count": len(targets),
            "multi_vcenter": is_multi_target(),
            "vcenters": targets,
            "skipped": skipped_targets() or None,
        }

    @ctx.gate.tool(ctx.mcp, required=Mode.READ)
    async def check_connectivity(vcenter: VCenterParam = None) -> dict[str, Any]:
        """Live login test over SOAP and REST, plus a privilege probe at the inventory root.

        Reports product/version/build, the session user, whether System.View/Read
        are granted at the root, how many hosts/VMs are visible (zero visible with
        a working login means the role is assigned at the wrong scope), and
        whether REST works (needed for appliance health and vCenter certificates).
        """
        result = await client_call(ctx, vcenter, probe_connectivity)
        if isinstance(result, dict) and "error" in result and "soap" not in result:
            return {"reachable": False, **result}
        return result  # type: ignore[no-any-return]


__all__ = ["probe_connectivity", "register_status_tools"]
