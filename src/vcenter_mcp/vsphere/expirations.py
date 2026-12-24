"""Certificate and license expiry reads.

Rank-6 and rank-11 problems in the research (cert and license expiry) are rare
but take out the management plane — the STS signing cert can expire with no
warning, and an expired license disconnects hosts. So these are read on every
health summary, not only when asked.

Sources:
  * vCenter Machine SSL     REST ``/api/vcenter/certificate-management/vcenter/tls``
  * STS signing chain       REST ``/api/vcenter/certificate-management/vcenter/signing-certificate``
  * Trusted roots           REST ``/api/vcenter/certificate-management/vcenter/trusted-root-chains``
  * ESXi host certificates  SOAP ``HostCertificateManager.certificateInfo``
  * Licenses                SOAP ``LicenseManager.licenses`` + assignment manager

The REST certificate endpoints are best-effort: a 404 is reported as
``unavailable`` for that item (older builds lack some), never as "no certs".
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from cryptography import x509
from pyVmomi import vim

from ..client import VCenterClient, VCenterError
from .collect import days_until, iso, moref, retrieve, retrieve_objects

EVAL_KEY = "00000-00000-00000-00000-00000"


def _pem_not_after(pem: str) -> datetime | None:
    try:
        cert = x509.load_pem_x509_certificate(pem.encode("ascii", "ignore"))
    except ValueError:
        return None
    return cert.not_valid_after_utc


def _pem_subject(pem: str) -> str | None:
    try:
        return x509.load_pem_x509_certificate(
            pem.encode("ascii", "ignore")
        ).subject.rfc4514_string()
    except ValueError:
        return None


def _cert_item(
    kind: str, subject: str | None, not_after: datetime | None, now: datetime, **extra: Any
) -> dict[str, Any]:
    return {
        "kind": kind,
        "subject": subject,
        "not_after": iso(not_after),
        "days_left": days_until(not_after, now),
        **{k: v for k, v in extra.items() if v is not None},
    }


def _parse_rest_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def vcenter_certificates(
    client: VCenterClient, now: datetime | None = None
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """vCenter-side certificates. Returns ``(items, unavailable)``."""
    now = now or datetime.now(UTC)
    items: list[dict[str, Any]] = []
    unavailable: list[dict[str, str]] = []

    try:
        tls = client.rest_get("/api/vcenter/certificate-management/vcenter/tls")
        items.append(
            _cert_item(
                "machine_ssl",
                tls.get("subject_dn") if isinstance(tls, dict) else None,
                _parse_rest_time(tls.get("valid_to")) if isinstance(tls, dict) else None,
                now,
            )
        )
    except VCenterError as err:
        unavailable.append({"item": "machine_ssl", "reason": err.message})

    try:
        sign = client.rest_get("/api/vcenter/certificate-management/vcenter/signing-certificate")
        chain = ((sign or {}).get("active_cert_chain") or {}).get("cert_chain") or []
        if chain:
            items.append(
                _cert_item("sts_signing", _pem_subject(chain[0]), _pem_not_after(chain[0]), now)
            )
        else:
            unavailable.append(
                {"item": "sts_signing", "reason": "response carried no active chain"}
            )
    except VCenterError as err:
        unavailable.append({"item": "sts_signing", "reason": err.message})

    try:
        roots = (
            client.rest_get("/api/vcenter/certificate-management/vcenter/trusted-root-chains") or []
        )
        for entry in roots[:25]:
            chain_id = entry.get("chain") if isinstance(entry, dict) else None
            if not chain_id:
                continue
            try:
                detail = client.rest_get(
                    f"/api/vcenter/certificate-management/vcenter/trusted-root-chains/{chain_id}"
                )
            except VCenterError as err:
                unavailable.append({"item": f"trusted_root:{chain_id}", "reason": err.message})
                continue
            pems = ((detail or {}).get("cert_chain") or {}).get("cert_chain") or []
            for pem in pems[:1]:
                items.append(
                    _cert_item(
                        "trusted_root", _pem_subject(pem), _pem_not_after(pem), now, chain=chain_id
                    )
                )
    except VCenterError as err:
        unavailable.append({"item": "trusted_roots", "reason": err.message})

    return items, unavailable


def host_certificates(
    si: Any, now: datetime | None = None
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """ESXi host certificate expiry via each host's certificate manager."""
    now = now or datetime.now(UTC)
    hosts = retrieve(
        si, vim.HostSystem, ["name", "configManager.certificateManager", "runtime.connectionState"]
    )
    managers = {}
    unavailable: list[dict[str, str]] = []
    for h in hosts.rows:
        mgr = h.get("configManager.certificateManager")
        if mgr is None:
            if str(h.get("runtime.connectionState")) == "connected":
                unavailable.append(
                    {"item": f"host:{h.get('name')}", "reason": "no certificate manager exposed"}
                )
            continue
        managers[moref(mgr)] = h
    got = retrieve_objects(
        si, [h["configManager.certificateManager"] for h in managers.values()], ["certificateInfo"]
    )
    items = []
    for r in got.rows:
        host = managers.get(r["moref"], {})
        info = r.get("certificateInfo")
        if info is None:
            continue
        items.append(
            _cert_item(
                "esxi_host",
                getattr(info, "subject", None),
                getattr(info, "notAfter", None),
                now,
                host=host.get("name"),
                host_moref=host.get("moref"),
                status=str(getattr(info, "status", "")) or None,
            )
        )
    return items, unavailable


def _license_expiry(props: Any) -> datetime | None:
    for kv in props or []:
        if getattr(kv, "key", None) == "expirationDate" and isinstance(
            getattr(kv, "value", None), datetime
        ):
            value: datetime = kv.value
            return value
    return None


def mask_key(key: str | None) -> str | None:
    if not key:
        return None
    return key if key == EVAL_KEY else f"*****-{key[-5:]}"


def licenses(si: Any, now: datetime | None = None) -> list[dict[str, Any]]:
    """License keys (masked) with edition, usage, expiry and assignments."""
    now = now or datetime.now(UTC)
    lm = si.content.licenseManager
    assigned: dict[str, list[str]] = {}
    try:
        for a in lm.licenseAssignmentManager.QueryAssignedLicenses() or []:
            key = getattr(getattr(a, "assignedLicense", None), "licenseKey", None)
            if key:
                assigned.setdefault(key, []).append(
                    str(getattr(a, "entityDisplayName", "") or a.entityId)
                )
    except Exception:
        assigned = {}
    out = []
    for lic in lm.licenses or []:
        key = getattr(lic, "licenseKey", None)
        expiry = _license_expiry(getattr(lic, "properties", None))
        is_eval = key == EVAL_KEY or getattr(lic, "editionKey", "") == "eval"
        out.append(
            {
                "name": getattr(lic, "name", None),
                "key": mask_key(key),
                "edition": getattr(lic, "editionKey", None),
                "used": getattr(lic, "used", None),
                "total": getattr(lic, "total", None),
                "cost_unit": getattr(lic, "costUnit", None),
                "expires": iso(expiry),
                "days_left": days_until(expiry, now),
                "perpetual": expiry is None and not is_eval,
                "evaluation": is_eval,
                "assigned_to": assigned.get(key or "", [])[:20],
            }
        )
    return out


__all__ = ["host_certificates", "licenses", "mask_key", "vcenter_certificates"]
