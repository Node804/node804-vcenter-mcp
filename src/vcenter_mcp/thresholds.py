"""Health thresholds, each with its source.

Sources conflict for several of these (see the research report's "Where the
evidence is thin" section). One set is encoded here and every problem the
server reports names the rule that fired, so the model can cite it. Override
any value with an env var of the same name prefixed ``VCENTER_TH_`` (e.g.
``VCENTER_TH_SNAPSHOT_WARN_DAYS=7``).
"""

from __future__ import annotations

import contextlib
import os
from dataclasses import dataclass, fields


@dataclass(frozen=True)
class Thresholds:
    # Snapshots — vCheck default 14 days; consolidation-needed is always a problem.
    snapshot_warn_days: float = 14
    snapshot_crit_days: float = 30
    # Datastores — vCheck uses 15% free; 20/10 is a common community band (unsourced).
    datastore_free_warn_pct: float = 20
    datastore_free_crit_pct: float = 10
    # Provisioned (used + uncommitted) vs capacity — vCheck default 150%.
    datastore_provisioned_warn_pct: float = 150
    # Certificates — vCenter's own alarm fires at 30 days; vCheck warns at 60.
    cert_warn_days: float = 60
    cert_crit_days: float = 30
    # Licenses — expired keys disconnect hosts (KB 416814).
    license_warn_days: float = 90
    license_crit_days: float = 30
    # VCSA file-based backup — Broadcom recommends daily.
    backup_max_age_hours: float = 26
    # Error/warning events counted for context in the health summary.
    event_window_hours: float = 24
    # VM CPU, averaged over the window and per vCPU (KB 386180, KB 308290).
    cpu_ready_warn_pct: float = 5
    cpu_ready_crit_pct: float = 10
    cpu_costop_warn_pct: float = 3
    cpu_limited_warn_pct: float = 1
    # Storage latency — KB 308290 uses 25 ms; other sources say 10 or 50.
    disk_latency_warn_ms: float = 25
    disk_latency_crit_ms: float = 50
    # Ballooning or swapping means the host is, or was, short of memory (unsourced).
    mem_balloon_warn_mb: float = 1
    mem_swapped_warn_mb: float = 1
    mem_swap_in_crit_kbps: float = 1
    # Host and cluster load — common operating defaults (unsourced).
    host_cpu_warn_pct: float = 90
    host_memory_warn_pct: float = 95
    capacity_warn_pct: float = 80
    # Audits (all unsourced defaults). vmx-14 is the vSphere 6.7 generation.
    vm_hardware_min: float = 14
    rightsize_cpu_peak_pct: float = 20
    rightsize_memory_peak_pct: float = 20
    compliance_scan_max_days: float = 7


def _load() -> Thresholds:
    overrides: dict[str, float] = {}
    for f in fields(Thresholds):
        raw = os.environ.get(f"VCENTER_TH_{f.name.upper()}")
        if raw:
            with contextlib.suppress(ValueError):
                overrides[f.name] = float(raw)
    return Thresholds(**overrides)


TH = _load()

SOURCES = {
    "snapshot_age": "vCheck-vSphere default (14 d)",
    "consolidation_needed": "runtime.consolidationNeeded (Broadcom KB 321365)",
    "datastore_free": "vCheck 15% / common 20%-10% band",
    "datastore_provisioned": "vCheck default 150% provisioned",
    "certificate": "vCenter certificate alarm (30 d) / vCheck (60 d)",
    "license": "KB 416814 — expired license disconnects hosts",
    "vcsa_backup": "Broadcom recommends daily VCSA file-based backup",
    "cpu_ready": "KB 386180: 5% baseline, 10% warning",
    "cpu_costop": "KB 308290: %CSTP above 3",
    "cpu_limited": "KB 308290: %MLMTD of 1 or more means a CPU limit is throttling",
    "disk_latency": "KB 308290: 25 ms; other sources use 10 or 50 ms",
    "memory_pressure": "server default, no vendor threshold",
    "host_load": "server default, no vendor threshold",
    "capacity": "server default, no vendor threshold",
    "vm_hardware": "server default, no vendor threshold",
    "rightsizing": "server default, no vendor threshold",
    "compliance_scan": "server default, no vendor threshold",
    "vsphere7_eogs": "vSphere 7 End of General Support 2025-10-02 (KB 415405)",
}

__all__ = ["SOURCES", "TH", "Thresholds"]
