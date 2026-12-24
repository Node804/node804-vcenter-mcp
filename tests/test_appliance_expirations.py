from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from vcenter_mcp.client import VCenterError
from vcenter_mcp.vsphere.appliance import appliance_health
from vcenter_mcp.vsphere.expirations import EVAL_KEY, licenses, mask_key, vcenter_certificates

NOW = datetime(2026, 11, 26, 12, 0, tzinfo=UTC)


class FakeRest:
    def __init__(self, routes: dict[str, Any]) -> None:
        self.routes = routes

    def rest_get(self, path: str) -> Any:
        if path not in self.routes:
            raise VCenterError(f"GET {path} failed with HTTP 404", kind="not_found", status=404)
        value = self.routes[path]
        if isinstance(value, Exception):
            raise value
        return value


def _pem(days: int, cn: str = "sts") -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(NOW - timedelta(days=700))
        .not_valid_after(NOW + timedelta(days=days))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def test_appliance_health_mixed_availability() -> None:
    routes = {
        f"/api/appliance/health/{s}": "green"
        for s in ("system", "load", "mem", "swap", "applmgmt", "software-packages")
    }
    routes["/api/appliance/health/storage"] = "orange"
    routes["/api/vcenter/services"] = {
        "vpxd": {"state": "STARTED", "startup_type": "AUTOMATIC", "health": "HEALTHY"},
        "vsphere-ui": {"state": "STOPPED", "startup_type": "AUTOMATIC", "health": "HEALTHY"},
        "manual-svc": {"state": "STOPPED", "startup_type": "MANUAL"},
    }
    routes["/api/appliance/recovery/backup/schedules"] = {"default": {}}
    routes["/api/appliance/recovery/backup/job/details"] = {
        "20261125-020000-x": {"status": "SUCCEEDED", "end_time": "2026-11-25T02:10:00Z"},
        "20261126-020000-y": {"status": "FAILED", "end_time": "2026-11-26T02:05:00Z"},
    }
    routes["/api/appliance/system/version"] = {"version": "8.0.3.00500", "build": "24322831"}
    out = appliance_health(FakeRest(routes), NOW)  # type: ignore[arg-type]
    assert out["not_green"] == {"storage": "orange"}
    assert [s["service"] for s in out["services_problem"]] == ["vsphere-ui"]
    assert out["backup"]["last_job"]["status"] == "FAILED"
    assert out["backup"]["last_job_age_hours"] == 9.9
    assert {u["item"] for u in out["unavailable"]} == {"health/database-storage", "timesync", "ntp"}
    assert "df -h" in out["partition_detail_unavailable"]


def test_vcenter_certificates_parse_and_unavailable() -> None:
    routes = {
        "/api/vcenter/certificate-management/vcenter/tls": {
            "subject_dn": "CN=vc",
            "valid_to": "2027-01-10T00:00:00.000Z",
        },
        "/api/vcenter/certificate-management/vcenter/signing-certificate": {
            "active_cert_chain": {"cert_chain": [_pem(12)]}
        },
        "/api/vcenter/certificate-management/vcenter/trusted-root-chains": VCenterError(
            "HTTP 403", status=403
        ),
    }
    items, unavailable = vcenter_certificates(FakeRest(routes), NOW)  # type: ignore[arg-type]
    by_kind = {i["kind"]: i for i in items}
    assert by_kind["machine_ssl"]["days_left"] == 44.5
    assert (
        by_kind["sts_signing"]["days_left"] == 12.0
        and by_kind["sts_signing"]["subject"] == "CN=sts"
    )
    assert unavailable == [{"item": "trusted_roots", "reason": "HTTP 403"}]


def test_licenses_mask_expiry_and_eval() -> None:
    expiring = SimpleNamespace(
        licenseKey="AAAAA-BBBBB-CCCCC-DDDDD-EEEEE",
        editionKey="esx.enterprisePlus.cpuPackage",
        name="vSphere 8 Ent+",
        total=8,
        used=6,
        costUnit="cpuPackage",
        properties=[SimpleNamespace(key="expirationDate", value=NOW + timedelta(days=20))],
    )
    evaluation = SimpleNamespace(
        licenseKey=EVAL_KEY,
        editionKey="eval",
        name="Evaluation",
        total=0,
        used=0,
        costUnit="",
        properties=[],
    )
    assignment = SimpleNamespace(
        entityId="host-1",
        entityDisplayName="esx1",
        assignedLicense=SimpleNamespace(licenseKey=EVAL_KEY),
    )
    lm = SimpleNamespace(
        licenses=[expiring, evaluation],
        licenseAssignmentManager=SimpleNamespace(QueryAssignedLicenses=lambda: [assignment]),
    )
    si = SimpleNamespace(content=SimpleNamespace(licenseManager=lm))
    rows = licenses(si, NOW)
    assert (
        rows[0]["key"] == "*****-EEEEE"
        and rows[0]["days_left"] == 20.0
        and not rows[0]["perpetual"]
    )
    assert rows[1]["evaluation"] and rows[1]["assigned_to"] == ["esx1"]
    assert mask_key(None) is None
