# Playbook — snapshots and "consolidation needed"

The #1 recurring vSphere problem in a Veeam shop. Usual causes, in order:

1. A Veeam **HotAdd proxy still holds the VM's disk** after the job (Veeam
   KB1775) → consolidation fails with a file lock.
2. Proxy overload / too many concurrent tasks → snapshot removal timed out
   (Broadcom KB 434571).
3. Not enough datastore free space to consolidate (KB 318856).
4. A human snapshot left behind ("before patch", months old).

## Steps

1. `get_snapshot_audit` (default `check_proxy_disks=true`).
   - `consolidation_needed` VMs first.
   - `backup_tool_name` snapshots: is a backup job running *now*?
   - `vms_holding_foreign_disks`: a proxy listed here outside a job window is
     the likely lock holder.
2. Is a job running? `list_tasks state=running` (look for snapshot tasks) and,
   if connected, vbr `get_job_states` / `list_sessions`. **During a running job
   all of the above is normal — stop and say so.**
3. Failed removals: `list_tasks state=error hours=48 entity=<vm moref>` — the
   error and the user (often the Veeam service account) tell you which job.
4. Space: `list_datastores pattern=<datastore>` — consolidation needs free space
   roughly the size of the delta disks.
5. Timeline if unclear: `query_events entity=<vm moref> hours=72`.

## Recommend (admin performs — this server can't)

- Proxy holding a disk: in vCenter, edit the proxy VM and remove (not delete
  from disk!) the foreign disk, then consolidate the VM. Confirm no job is running
  first.
- Space: free space or Storage vMotion before consolidating.
- Human snapshots: confirm the owner, then delete.

Report: VM, cause (with evidence), safe next action, what to check in Veeam.
