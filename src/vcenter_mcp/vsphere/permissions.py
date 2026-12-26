"""Role and permission review for ``audit_permissions``. Pure functions over API objects."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from .audit import Audit, Rule, Rules
from .collect import moref

NOT_CHECKED = (
    "global permissions, which this API does not document as included",
    "who is in each group, and nested groups",
    "single sign-on password, lockout and identity-source settings",
    "principals that no longer exist in the directory",
    "permissions on objects this server's account cannot see",
)

PERMISSION_RULES: Rules = {
    "own_account_writes": Rule("warning", "this server's own account can only read"),
    "admin_user": Rule("warning", "administrator rights go to groups, not to single users"),
    "root_not_propagated": Rule("warning", "permissions on the root propagate to children"),
    "admin_group": Rule("info", "review who is in each group with administrator rights"),
    "admin_service": Rule("info", "looks like a vCenter service account, by name only: confirm it"),
    "sensitive_role": Rule("info", "review custom roles that hold sensitive privileges"),
    "unused_role": Rule("info", "custom roles are used by a visible permission"),
}

ADMIN_PRIVILEGES = frozenset(
    {
        "Authorization.ModifyPermissions",
        "Authorization.ModifyRoles",
        "Authorization.ReassignRolePermissions",
    }
)
"""Any of these lets the holder give out more rights, so it equals administrator."""

SENSITIVE_PRIVILEGES = ADMIN_PRIVILEGES | {
    "Datastore.FileManagement",
    "Global.Settings",
    "Host.Config.AdvancedConfig",
    "Host.Config.Maintenance",
    "VirtualMachine.GuestOperations.Execute",
    "VirtualMachine.GuestOperations.Modify",
    "VirtualMachine.Inventory.Delete",
    "VirtualMachine.Provisioning.GetVmFiles",
}

_READ_ONLY = re.compile(r"^System\.|^Global\.Licenses$")
_SERVICE = re.compile(
    r"\\(machine|vpxd|vpxd-extension|vsphere-webclient|vsphere-ui|wcp|hvc)-[0-9a-f-]{36}$", re.I
)


def assignment_rows(
    permissions: Iterable[Any], roles: dict[int, Any], names: dict[str, str], audit: Audit
) -> list[dict[str, Any]]:
    """One row per permission. ``name`` is the principal."""
    rows = []
    for p in permissions:
        ref = moref(p.entity)
        role = roles.get(p.roleId)
        entity = names.get(ref or "") or ref
        if role is None:
            audit.gap(p.principal, f"Its role (id {p.roleId}) on {entity} could not be read.")
        rows.append(
            {
                "name": p.principal,
                "group": bool(p.group),
                "role": getattr(role, "name", None),
                "role_id": p.roleId,
                "entity": entity,
                "entity_moref": ref,
                "propagate": bool(p.propagate),
                "admin": bool(role and ADMIN_PRIVILEGES & set(role.privilege or [])),
            }
        )
    return sorted(rows, key=lambda r: (str(r["name"]).lower(), str(r["entity"])))


def analyze_assignments(rows: list[dict[str, Any]], root: str | None, audit: Audit) -> None:
    for r in rows:
        where = {"role": r["role"], "entity": r["entity"]}
        if r["admin"]:
            check = "admin_group" if r["group"] else "admin_user"
            if not r["group"] and _SERVICE.search(str(r["name"])):
                check = "admin_service"
            audit.add(check, r, None, **where)
        if r["entity_moref"] == root and not r["propagate"]:
            audit.add("root_not_propagated", r, None, **where)
    # There is always a permission on the root, so not seeing one means a restricted view.
    if not any(r["entity_moref"] == root for r in rows):
        audit.gap("root permissions", "No permission on the inventory root is visible.")


def analyze_roles(roles: Iterable[Any], rows: list[dict[str, Any]], audit: Audit) -> None:
    used = {r["role_id"] for r in rows}
    for role in roles:
        if role.system:
            continue
        row = {"name": role.name}
        held = sorted(SENSITIVE_PRIVILEGES & set(role.privilege or []))
        if held:
            audit.add("sensitive_role", row, ", ".join(held))
        if role.roleId not in used:
            audit.add("unused_role", row, "it may still be used by a global permission")


def analyze_own_account(user: str | None, granted: set[str], audit: Audit) -> None:
    """Whether the account this server logs in with can change anything."""
    if not user or not granted:
        audit.gap("this server's account", "Its own privileges at the root could not be read.")
        return
    extra = sorted(p for p in granted if not _READ_ONLY.match(p))
    if extra:
        more = f" (+{len(extra) - 10} more)" if len(extra) > 10 else ""
        audit.add("own_account_writes", {"name": user}, ", ".join(extra[:10]) + more)


__all__ = [
    "NOT_CHECKED",
    "PERMISSION_RULES",
    "analyze_assignments",
    "analyze_own_account",
    "analyze_roles",
    "assignment_rows",
]
