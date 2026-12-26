"""Shared shape for the audit tools: findings grouped by check, with an honest status.

An audit can match hundreds of objects, so findings are grouped: each check gives its
severity, its rule, the full count and a few items. One check can then be paged.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from node804_mcp_toolkit import Pagination, paginate

ITEMS_SHOWN = 10
_SEVERITY_ORDER = {"critical": 0, "warning": 1, "info": 2}


@dataclass(frozen=True)
class Rule:
    severity: str
    text: str


Rules = Mapping[str, Rule]


@dataclass
class Audit:
    """Findings, and what could not be determined."""

    findings: list[dict[str, Any]] = field(default_factory=list)
    gaps: list[dict[str, Any]] = field(default_factory=list)

    def add(self, check: str, row: Mapping[str, Any], detail: str | None, **extra: Any) -> None:
        """Record that ``row`` (anything with name and moref) matches ``check``."""
        item = {"name": row.get("name"), "moref": row.get("moref"), "detail": detail, **extra}
        self.findings.append(
            {"check": check, "item": {k: v for k, v in item.items() if v is not None}}
        )

    def gap(self, item: Any, reason: str) -> None:
        self.gaps.append({"item": item, "reason": reason})


def unknown_check(check: str | None, rules: Rules) -> dict[str, Any] | None:
    if check is None or check in rules:
        return None
    return {"error": f"No check named '{check}'. Checks: {', '.join(sorted(rules))}."}


def _group(
    check: str, items: list[dict[str, Any]], rule: Rule, page: Pagination | None
) -> dict[str, Any]:
    items = sorted(items, key=lambda i: str(i.get("name") or "").lower())
    shown = paginate(items, page.limit, page.offset) if page else items[:ITEMS_SHOWN]
    return {
        "check": check,
        "severity": rule.severity,
        "rule": rule.text,
        "count": len(items),
        "items": shown,
    }


def report(
    audit: Audit,
    rules: Rules,
    *,
    checked: dict[str, int],
    not_checked: tuple[str, ...],
    partial: dict[str, Any],
    check: str | None = None,
    page: Pagination | None = None,
) -> dict[str, Any]:
    """The tool result. Any gap or withheld data makes the status ``incomplete``."""
    by_check: dict[str, list[dict[str, Any]]] = {}
    for f in audit.findings:
        if check in (None, f["check"]):
            by_check.setdefault(f["check"], []).append(f["item"])
    order = list(rules)
    names = sorted(by_check, key=lambda c: (_SEVERITY_ORDER[rules[c].severity], order.index(c)))
    groups = [_group(c, by_check[c], rules[c], page if check else None) for c in names]
    status = "findings" if groups else "no_findings"
    out: dict[str, Any] = {
        "status": "incomplete" if audit.gaps or partial else status,
        "checked": checked,
        "findings": groups,
        "not_checked": list(not_checked),
    }
    if check and page and groups and groups[0]["count"] > page.offset + len(groups[0]["items"]):
        out["next_offset"] = page.offset + len(groups[0]["items"])
    return out


__all__ = ["Audit", "Rule", "Rules", "report", "unknown_check"]
