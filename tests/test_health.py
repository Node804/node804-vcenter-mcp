from __future__ import annotations

from vcenter_mcp.thresholds import Thresholds
from vcenter_mcp.vsphere import health as H

TH = Thresholds()


def _sev(problems: list[dict]) -> list[tuple[str, str]]:
    return [(p["severity"], p.get("entity") or p["summary"]) for p in problems]


def test_alarms_skip_acknowledged() -> None:
    probs = H.analyze_alarms(
        [
            {
                "alarm": "Host connection",
                "status": "red",
                "entity": "esx1",
                "entity_type": "HostSystem",
                "acknowledged": False,
            },
            {
                "alarm": "Datastore usage",
                "status": "yellow",
                "entity": "ds1",
                "entity_type": "Datastore",
                "acknowledged": True,
            },
        ]
    )
    assert _sev(probs) == [("critical", "esx1")]


def test_hosts_states() -> None:
    probs = H.analyze_hosts(
        [
            {"name": "a", "connection_state": "notResponding"},
            {"name": "b", "connection_state": "disconnected"},
            {
                "name": "c",
                "connection_state": "connected",
                "maintenance_mode": True,
                "reboot_required": True,
            },
            {"name": "d", "connection_state": "connected", "status": "green"},
        ]
    )
    sev = _sev(probs)
    assert ("critical", "a") in sev and ("critical", "b") in sev
    assert ("info", "c") in sev and ("warning", "c") in sev
    assert not any(e == "d" for _, e in sev)
    assert "UDP 902" in probs[0]["summary"]
    assert "LICENSE EXPIRY" in probs[1]["summary"]


def test_datastores_thresholds() -> None:
    probs = H.analyze_datastores(
        [
            {"name": "crit", "free_pct": 5.0, "provisioned_pct": 100},
            {"name": "warn", "free_pct": 15.0, "provisioned_pct": 160},
            {"name": "ok", "free_pct": 50.0, "provisioned_pct": 120},
            {"name": "gone", "accessible": False},
        ],
        TH,
    )
    sev = _sev(probs)
    assert ("critical", "crit") in sev and ("critical", "gone") in sev
    assert sev.count(("warning", "warn")) == 2  # low free + overprovisioned
    assert not any(e == "ok" for _, e in sev)
    assert all("rule" in p for p in probs if p["entity"] != "gone")


def test_snapshots_age_and_consolidation() -> None:
    probs = H.analyze_snapshots(
        [
            {"name": "old", "snapshots": [{"age_days": 45}], "snapshot_gb": 12},
            {"name": "mid", "snapshots": [{"age_days": 20}]},
            {"name": "new", "snapshots": [{"age_days": 2}]},
            {"name": "stuck", "snapshots": [], "consolidation_needed": True},
        ],
        TH,
    )
    assert _sev(probs) == [("critical", "old"), ("warning", "mid"), ("critical", "stuck")]


def test_expiry_certificates_and_licenses() -> None:
    probs = H.analyze_certificates(
        [
            {"kind": "sts_signing", "days_left": -2},
            {"kind": "machine_ssl", "days_left": 20},
            {"kind": "esxi_host", "host": "esx1", "host_moref": "host-1", "days_left": 45},
            {"kind": "trusted_root", "days_left": 900},
            {"kind": "machine_ssl", "days_left": None},
        ],
        TH,
    )
    assert [p["severity"] for p in probs] == ["critical", "critical", "warning"]
    assert "EXPIRED" in probs[0]["summary"] and probs[2]["moref"] == "host-1"
    lic = H.analyze_licenses(
        [
            {"name": "vSphere 8 Ent+", "key": "*****-ABCDE", "days_left": 10},
            {"name": "eval", "evaluation": True, "assigned_to": ["esx1"]},
            {"name": "perpetual", "perpetual": True, "days_left": None},
        ],
        TH,
    )
    assert [p["severity"] for p in lic] == ["critical", "warning"]


def test_appliance_and_version() -> None:
    probs = H.analyze_appliance(
        {
            "not_green": {"storage": "orange", "swap": "yellow"},
            "services_problem": [{"service": "vpxd", "state": "STOPPED"}],
            "backup": {
                "schedules_configured": 0,
                "last_job": {"status": "FAILED"},
                "last_job_age_hours": 80,
            },
        },
        TH,
    )
    summaries = " | ".join(p["summary"] for p in probs)
    assert "storage health is orange" in summaries and "df -h" in summaries
    assert (
        "vpxd" in summaries and "FAILED" in summaries and "No VCSA file-based backup" in summaries
    )
    assert "80 hours" in summaries
    assert H.analyze_version("7.0.3") and not H.analyze_version("8.0.3")


def test_clusters_and_sort() -> None:
    probs = H.analyze_clusters(
        [
            {"name": "Prod", "host_count": 3, "ha_enabled": False, "status": "green"},
            {"name": "Solo", "host_count": 1, "ha_enabled": False, "status": "red"},
        ]
    )
    ordered = H.sort_problems(probs)
    assert ordered[0]["severity"] == "critical" and ordered[0]["entity"] == "Solo"
    assert ordered[1]["entity"] == "Prod"
