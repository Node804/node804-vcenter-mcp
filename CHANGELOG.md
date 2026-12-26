# Changelog

## 0.3.0 — unreleased

- Five read-only audits: `audit_vms`, `audit_host_config`, `find_reclaimable_capacity`, `get_lifecycle_compliance` and `audit_permissions`. Findings are grouped by check, with the rule and a full count. Missing data gives `incomplete`, never `no_findings`. Criteria are in `docs/audits.md`.
- New `VCENTER_TH_*` thresholds: `VM_HARDWARE_MIN`, `RIGHTSIZE_CPU_PEAK_PCT`, `RIGHTSIZE_MEMORY_PEAK_PCT` and `COMPLIANCE_SCAN_MAX_DAYS`.

## 0.2.0 — unreleased

- `get_performance` and `find_contention`: CPU ready, co-stop and limit % per vCPU, CPU/memory latency %, ballooning, swapping and disk latency, with the sample interval and statistics level. Counters that were not collected are `unavailable`, never zero.
- `get_storage_paths` and `get_datastore_backing`: dead, single and uneven paths; datastore to NAA/LUN or NFS export to host mounts, and back from a NAA ID.
- `list_clusters`, `get_cluster_capacity` (N and N-1, largest host lost) and `check_maintenance_readiness`. Readiness needs one host that meets all of a VM's needs. Unreadable data gives `unknown` or `incomplete`, never `fits` or `ready`.
- `get_properties` reads named vSphere properties. Paths that can hold credentials are refused, or withheld when nested. Logins inside URLs are masked, and custom attributes are left to `get_vm_details`.
- New `VCENTER_TH_*` thresholds for performance and capacity.
- Development: the repo check and CI also run security lint, a secret scan, a dependency vulnerability audit, and complexity, duplicate-code and size limits. `scripts/bootstrap.py` sets up a clone from locked dependencies, and an end-to-end test starts the real server.

## 0.1.0 — unreleased

- Session manager (SOAP + REST, re-login, reconnect, 503 backoff), target config (file + keychain + env), bulk PropertyCollector reads, name cache.
- 15 read tools (health summary, alarms, appliance, expirations, VM/host/datastore inventory, snapshot audit, events, tasks), server instructions, vsphere-engineer skill.
- `get_expirations` returns certificates when the account cannot read licenses; licenses are listed under `unavailable`.
- `get_health_summary` reports `incomplete`, never `healthy`, when anything is `unavailable`, no hosts are visible, or the alarm list is withheld.
- `node804-vcenter-setup` manages targets (`add`, `defaults`, `list`, `test`, `remove`) and stores passwords in the OS keychain. Plaintext passwords in `vcenters.json` are moved there on load.
