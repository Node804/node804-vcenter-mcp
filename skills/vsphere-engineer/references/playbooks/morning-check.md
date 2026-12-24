# Playbook — morning check ("is vSphere healthy?")

Goal: a verdict (Healthy / Problems / Incomplete) and a short ranked list, the
way vCheck emails it: problems only.

## Steps

1. `get_health_summary`. If `status` is `incomplete`, say which checks failed
   (`checks_failed`, `partial`, `unavailable`) — those areas are **unknown**.
2. For each critical problem, follow its `next` tool once. Don't drill into
   warnings unless asked.
3. Cross-system (when those servers are connected):
   - HPE-MSA `get_health_summary` — array faults explain inaccessible datastores
     and path loss.
   - vbr `get_job_states` / `list_sessions` for last night — failed jobs often
     explain leftover snapshots and consolidation-needed VMs.
   - panos HA / system status — only if hosts are notResponding.
4. Report one digest: vCenter → storage → backup → network.

## Report shape

```
vSphere: PROBLEMS (2 critical, 3 warning) — checks incomplete: appliance (HTTP 403)
Critical
  - sql01 needs disk consolidation (KB 321365) → likely Veeam proxy hold; see snapshot playbook
  - esx03 notResponding (UDP 902 heartbeat) → check firewall/hostd
Warning
  - MSA-B datastore 14% free (rule: <20%) …
Not checked: VCSA appliance health (REST 403 — service account lacks appliance read)
```
