# Audit tools: acceptance criteria

Five read-only tools. Tests: `tests/test_audit_*.py`.

## All audits

1. Every tool is `Mode.READ` and calls only read methods. Nothing starts a scan.
2. `status` is `findings`, `no_findings` or `incomplete`. It is `incomplete` whenever anything
   in scope was withheld, unreadable or not visible, even if there are findings.
3. Findings are grouped by check. Each group has a severity, the rule with its source, the full
   count and the first 10 items. `check=` returns one group in pages.
4. What no check can see is listed in `not_checked`.

## Per tool

- `audit_vms`: connection state, waiting questions, VMware Tools, connected media, CPU and memory
  limits, network adapters, virtual hardware version, guest OS mismatch, duplicate names. Checks
  that need a running VM skip the others. An unreadable value is a gap, never a pass.
- `audit_host_config`: hardening against the vSphere 8 Security Configuration Guide (P0/P1 =
  warning, P2 = info), and drift between hosts of one cluster. The value most hosts share is the
  reference; with no majority every host is listed. Only named advanced options are returned.
- `find_reclaimable_capacity`: powered-off and suspended VMs, old snapshots, empty datastores, and
  oversized VMs from history. A VM without samples for at least half the window is not judged.
  Space in a powered-off VM's snapshots is counted once.
- `get_lifecycle_compliance`: the last vLCM image result per cluster. No result, a cluster not
  managed by an image, or an unknown status is a gap, never compliant.
- `audit_permissions`: administrator-equivalent grants, roles that hold sensitive privileges, unused
  roles, root permissions that do not propagate, and whether this server's own account can write.
