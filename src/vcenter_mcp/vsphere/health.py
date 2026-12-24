"""Problems-only health analysis (vCheck-style: healthy sections are omitted).

Analyzers are pure functions over row dicts so thresholds are unit-tested
without a vCenter. Each returns a list of *problems*:

    {"severity": "critical"|"warning"|"info", "check": ..., "entity": ...,
     "moref": ..., "summary": ..., "evidence": {...}, "rule": ..., "next": ...}

``rule`` names the threshold and its source so the model can cite it;
``next`` names the tool to call for detail.
"""

from __future__ import annotations

from typing import Any

from ..thresholds import SOURCES, TH, Thresholds

Problem = dict[str, Any]


def _p(
    severity: str,
    check: str,
    summary: str,
    *,
    entity: str | None = None,
    moref: str | None = None,
    evidence: dict[str, Any] | None = None,
    rule: str | None = None,
    next_tool: str | None = None,
) -> Problem:
    out: Problem = {"severity": severity, "check": check, "summary": summary}
    if entity is not None:
        out["entity"] = entity
    if moref is not None:
        out["moref"] = moref
    if evidence:
        out["evidence"] = {k: v for k, v in evidence.items() if v is not None}
    if rule:
        out["rule"] = rule
    if next_tool:
        out["next"] = next_tool
    return out


def analyze_alarms(alarms: list[dict[str, Any]]) -> list[Problem]:
    out = []
    for a in alarms:
        if a.get("acknowledged"):
            continue
        sev = {"red": "critical", "yellow": "warning"}.get(a.get("status", ""), "info")
        out.append(
            _p(
                sev,
                "alarms",
                f"Alarm '{a.get('alarm')}' on {a.get('entity_type')} {a.get('entity')}",
                entity=a.get("entity"),
                moref=a.get("entity_moref"),
                evidence={"since": a.get("time"), "status": a.get("status")},
                next_tool="get_alarms",
            )
        )
    return out


def analyze_hosts(hosts: list[dict[str, Any]]) -> list[Problem]:
    out = []
    for h in hosts:
        name, ref = h.get("name"), h.get("moref")
        state = h.get("connection_state")
        if state and state != "connected":
            hint = (
                "Heartbeat lost (UDP 902 host->vCenter, ~60 s). Check firewall, hostd, network."
                if state == "notResponding"
                else "Disconnected: user action or LICENSE EXPIRY. VMs keep running."
            )
            out.append(
                _p(
                    "critical",
                    "hosts",
                    f"Host {name} is {state}. {hint}",
                    entity=name,
                    moref=ref,
                    evidence={"cluster": h.get("cluster")},
                    next_tool="query_events",
                )
            )
            continue
        if h.get("maintenance_mode"):
            out.append(
                _p("info", "hosts", f"Host {name} is in maintenance mode", entity=name, moref=ref)
            )
        if h.get("reboot_required"):
            out.append(
                _p("warning", "hosts", f"Host {name} needs a reboot", entity=name, moref=ref)
            )
        if h.get("status") == "red":
            out.append(
                _p(
                    "critical",
                    "hosts",
                    f"Host {name} overall status is red",
                    entity=name,
                    moref=ref,
                    evidence={"config_issues": h.get("config_issues") or None},
                    next_tool="get_host_details",
                )
            )
        elif h.get("config_issues"):
            out.append(
                _p(
                    "warning",
                    "hosts",
                    f"Host {name} has {len(h['config_issues'])} configuration issue(s)",
                    entity=name,
                    moref=ref,
                    evidence={"config_issues": h["config_issues"]},
                    next_tool="get_host_details",
                )
            )
    return out


def analyze_datastores(datastores: list[dict[str, Any]], th: Thresholds = TH) -> list[Problem]:
    out = []
    for d in datastores:
        name, ref = d.get("name"), d.get("moref")
        if d.get("accessible") is False:
            out.append(
                _p(
                    "critical",
                    "datastores",
                    f"Datastore {name} is inaccessible",
                    entity=name,
                    moref=ref,
                    next_tool="list_datastores",
                )
            )
            continue
        free = d.get("free_pct")
        ev = {
            "free_pct": free,
            "free_gb": d.get("free_gb"),
            "capacity_gb": d.get("capacity_gb"),
            "provisioned_pct": d.get("provisioned_pct"),
        }
        if free is not None and free < th.datastore_free_crit_pct:
            out.append(
                _p(
                    "critical",
                    "datastores",
                    f"Datastore {name} has {free}% free",
                    entity=name,
                    moref=ref,
                    evidence=ev,
                    rule=f"free < {th.datastore_free_crit_pct:g}% ({SOURCES['datastore_free']})",
                    next_tool="get_snapshot_audit",
                )
            )
        elif free is not None and free < th.datastore_free_warn_pct:
            out.append(
                _p(
                    "warning",
                    "datastores",
                    f"Datastore {name} has {free}% free",
                    entity=name,
                    moref=ref,
                    evidence=ev,
                    rule=f"free < {th.datastore_free_warn_pct:g}% ({SOURCES['datastore_free']})",
                    next_tool="get_snapshot_audit",
                )
            )
        prov = d.get("provisioned_pct")
        if prov is not None and prov > th.datastore_provisioned_warn_pct:
            out.append(
                _p(
                    "warning",
                    "datastores",
                    f"Datastore {name} is {prov}% provisioned (thin overcommit)",
                    entity=name,
                    moref=ref,
                    evidence=ev,
                    rule=f"provisioned > {th.datastore_provisioned_warn_pct:g}% ({SOURCES['datastore_provisioned']})",
                )
            )
    return out


def analyze_snapshots(vms: list[dict[str, Any]], th: Thresholds = TH) -> list[Problem]:
    """``vms`` rows: name, moref, consolidation_needed, snapshots[...], snapshot_gb."""
    out = []
    for vm in vms:
        name, ref = vm.get("name"), vm.get("moref")
        if vm.get("consolidation_needed"):
            out.append(
                _p(
                    "critical",
                    "snapshots",
                    f"VM {name} needs disk consolidation",
                    entity=name,
                    moref=ref,
                    evidence={"snapshot_count": len(vm.get("snapshots") or [])},
                    rule=SOURCES["consolidation_needed"],
                    next_tool="get_snapshot_audit",
                )
            )
        snaps = vm.get("snapshots") or []
        if not snaps:
            continue
        oldest = max((s.get("age_days") or 0) for s in snaps)
        if oldest >= th.snapshot_warn_days:
            sev = "critical" if oldest >= th.snapshot_crit_days else "warning"
            out.append(
                _p(
                    sev,
                    "snapshots",
                    f"VM {name} has {len(snaps)} snapshot(s), oldest {oldest:g} days",
                    entity=name,
                    moref=ref,
                    evidence={
                        "oldest_days": oldest,
                        "snapshot_gb": vm.get("snapshot_gb"),
                        "names": [s.get("name") for s in snaps][:5],
                    },
                    rule=f"age >= {th.snapshot_warn_days:g} d ({SOURCES['snapshot_age']})",
                    next_tool="get_snapshot_audit",
                )
            )
    return out


def _expiry_problem(
    check: str, label: str, days_left: Any, th_warn: float, th_crit: float, rule: str, **extra: Any
) -> Problem | None:
    if days_left is None:
        return None
    if days_left < 0:
        sev, text = "critical", f"{label} EXPIRED {abs(days_left):g} days ago"
    elif days_left <= th_crit:
        sev, text = "critical", f"{label} expires in {days_left:g} days"
    elif days_left <= th_warn:
        sev, text = "warning", f"{label} expires in {days_left:g} days"
    else:
        return None
    return _p(
        sev,
        check,
        text,
        evidence={"days_left": days_left, **extra},
        rule=rule,
        next_tool="get_expirations",
    )


def analyze_certificates(certs: list[dict[str, Any]], th: Thresholds = TH) -> list[Problem]:
    out = []
    for c in certs:
        label = c["kind"].replace("_", " ")
        if c.get("host"):
            label = f"{label} certificate on {c['host']}"
        else:
            label = f"vCenter {label} certificate"
        p = _expiry_problem(
            "certificates",
            label,
            c.get("days_left"),
            th.cert_warn_days,
            th.cert_crit_days,
            f"<= {th.cert_warn_days:g}/{th.cert_crit_days:g} d ({SOURCES['certificate']})",
            subject=c.get("subject"),
            not_after=c.get("not_after"),
        )
        if p:
            if c.get("host_moref"):
                p["moref"] = c["host_moref"]
            out.append(p)
    return out


def analyze_licenses(lics: list[dict[str, Any]], th: Thresholds = TH) -> list[Problem]:
    out = []
    for lic in lics:
        label = f"License {lic.get('name') or lic.get('edition')} ({lic.get('key')})"
        if lic.get("evaluation") and lic.get("assigned_to"):
            out.append(
                _p(
                    "warning",
                    "licenses",
                    f"Evaluation license in use by {', '.join(lic['assigned_to'][:3])}",
                    evidence={"days_left": lic.get("days_left")},
                    rule=SOURCES["license"],
                    next_tool="get_expirations",
                )
            )
            continue
        p = _expiry_problem(
            "licenses",
            label,
            lic.get("days_left"),
            th.license_warn_days,
            th.license_crit_days,
            f"<= {th.license_warn_days:g}/{th.license_crit_days:g} d ({SOURCES['license']})",
            assigned_to=lic.get("assigned_to") or None,
        )
        if p:
            out.append(p)
    return out


def analyze_appliance(app: dict[str, Any], th: Thresholds = TH) -> list[Problem]:
    out = []
    for sub, colour in (app.get("not_green") or {}).items():
        sev = "critical" if colour in ("red", "orange") else "warning"
        summary = f"VCSA {sub} health is {colour}"
        if sub == "storage":
            summary += " — a partition may be filling (vpxd stops at 95%); check df -h over SSH"
        out.append(
            _p(
                sev,
                "appliance",
                summary,
                evidence={"colour": colour},
                next_tool="get_appliance_health",
            )
        )
    for svc in app.get("services_problem") or []:
        out.append(
            _p(
                "critical" if svc.get("state") != "STARTED" else "warning",
                "appliance",
                f"VCSA service {svc['service']} is {svc.get('state') or svc.get('health')}",
                evidence=svc,
                next_tool="get_appliance_health",
            )
        )
    backup = app.get("backup") or {}
    if "schedules_configured" in backup and not backup.get("schedules_configured"):
        out.append(
            _p(
                "warning",
                "appliance",
                "No VCSA file-based backup schedule is configured",
                rule=SOURCES["vcsa_backup"],
                next_tool="get_appliance_health",
            )
        )
    last = backup.get("last_job")
    if isinstance(last, dict) and str(last.get("status", "")).upper() == "FAILED":
        out.append(
            _p(
                "critical",
                "appliance",
                "Last VCSA backup job FAILED",
                evidence=last,
                rule=SOURCES["vcsa_backup"],
                next_tool="get_appliance_health",
            )
        )
    age = backup.get("last_job_age_hours")
    if age is not None and age > th.backup_max_age_hours:
        out.append(
            _p(
                "warning",
                "appliance",
                f"Last VCSA backup ran {age:g} hours ago",
                evidence={"last_job": last},
                rule=f"> {th.backup_max_age_hours:g} h ({SOURCES['vcsa_backup']})",
            )
        )
    return out


def analyze_version(version: str | None) -> list[Problem]:
    if version and version.split(".")[0] in ("6", "7"):
        return [
            _p(
                "warning",
                "lifecycle",
                f"vCenter {version} is past End of General Support (no patches)",
                rule=SOURCES["vsphere7_eogs"],
            )
        ]
    return []


def analyze_clusters(clusters: list[dict[str, Any]]) -> list[Problem]:
    """``clusters`` rows: name, moref, host_count, ha_enabled, admission_control, status, config_issues."""
    out = []
    for c in clusters:
        name, ref = c.get("name"), c.get("moref")
        if c.get("host_count", 0) > 1 and c.get("ha_enabled") is False:
            out.append(
                _p(
                    "warning",
                    "clusters",
                    f"Cluster {name} has vSphere HA disabled",
                    entity=name,
                    moref=ref,
                )
            )
        if c.get("status") == "red":
            out.append(
                _p(
                    "critical",
                    "clusters",
                    f"Cluster {name} overall status is red",
                    entity=name,
                    moref=ref,
                    evidence={"config_issues": c.get("config_issues") or None},
                )
            )
        elif c.get("config_issues"):
            out.append(
                _p(
                    "warning",
                    "clusters",
                    f"Cluster {name} has configuration issue(s)",
                    entity=name,
                    moref=ref,
                    evidence={"config_issues": c["config_issues"]},
                )
            )
    return out


SEVERITY_ORDER = {"critical": 0, "warning": 1, "info": 2}


def sort_problems(problems: list[Problem]) -> list[Problem]:
    return sorted(
        problems,
        key=lambda p: (SEVERITY_ORDER.get(p["severity"], 3), p["check"], str(p.get("entity", ""))),
    )


__all__ = [
    "analyze_alarms",
    "analyze_appliance",
    "analyze_certificates",
    "analyze_clusters",
    "analyze_datastores",
    "analyze_hosts",
    "analyze_licenses",
    "analyze_snapshots",
    "analyze_version",
    "sort_problems",
]
