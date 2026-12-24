# Playbook — datastore full / filling up

## Steps

1. `list_datastores below_free_pct=20` (sorted by free % ascending). Note
   `provisioned_pct` — over 150% means thin disks can grow past capacity.
2. What is eating it:
   - `get_snapshot_audit` — snapshot deltas are the classic fast grower
     (check `snapshot_gb` on VMs on that datastore).
   - `search_vms datastore=<name> verbose=true` — largest `used_gb`, powered-off
     VMs (candidates to move or reclaim), thin vs provisioned.
3. Trend / cause in time: `query_events hours=72 event_types=["DatastoreFileDeletedEvent"]`
   is rarely useful; instead check recent `list_tasks` for clones, snapshot
   creates and Storage vMotions onto it.
4. Array side (HPE-MSA): match `naa_extents` to the MSA volume WWN; check the
   pool behind it — a thin MSA pool can fill before the datastore does.

## Recommend

- Remove stale snapshots (after confirming owner / no running backup).
- Storage vMotion the largest or least critical VMs to a datastore with headroom.
- Expand the MSA volume then grow the VMFS (admin action).
- If `provisioned_pct` is high, warn that free space can vanish quickly.

Note: consolidating a snapshot itself needs free space — don't let the
datastore fill completely before cleaning up.
