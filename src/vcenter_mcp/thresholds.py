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
    "vsphere7_eogs": "vSphere 7 End of General Support 2025-10-02 (KB 415405)",
}

__all__ = ["SOURCES", "TH", "Thresholds"]
