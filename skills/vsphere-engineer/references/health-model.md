# vSphere health model

vSphere has no single `health` field. Health is spread across:

| Signal | Where | Meaning |
|---|---|---|
| `status` (overallStatus) | VMs, hosts, clusters, datastores | green OK · yellow warning · red problem · **gray unknown (not healthy)** |
| `connection_state` | hosts, VMs | `connected` · `notResponding` · `disconnected` |
| Triggered alarms | `get_alarms` | red/yellow, acknowledged or not |
| VCSA colours | `get_appliance_health` | green · yellow warning · orange/red unhealthy · gray unknown |
| Config issues | hosts, clusters | free-text issues vCenter raises (HA, network redundancy …) |

## Host states

- **notResponding** — vCenter lost heartbeats (UDP 902 host→vCenter every 10 s;
  marked after ~60 s). Drops on a regular ~60 s cycle usually mean a firewall
  blocks UDP 902. Check the PAN-OS policy, hostd on the host, and recent
  snapshot stuns. VMs keep running.
- **disconnected** — someone disconnected it, *or the host/vCenter license
  expired* (KB 416814). VMs keep running. Check `get_expirations`.

## Thresholds (server defaults; override with `VCENTER_TH_*`)

| Check | Warning | Critical | Source |
|---|---|---|---|
| Snapshot age | ≥ 14 d | ≥ 30 d | vCheck default 14 d |
| Consolidation needed | — | always | Broadcom KB 321365 |
| Datastore free | < 20% | < 10% | vCheck 15%; 20/10 band is common but unsourced |
| Datastore provisioned | > 150% | — | vCheck default |
| Certificate days left | ≤ 60 | ≤ 30 / expired | vCenter alarm 30 d; vCheck 60 d |
| License days left | ≤ 90 | ≤ 30 / expired | KB 416814 (expiry disconnects hosts) |
| VCSA backup age | > 26 h | last job FAILED | Broadcom: daily backups |
| CPU ready, per vCPU | ≥ 5% | ≥ 10% | KB 386180 |
| CPU co-stop, per vCPU | ≥ 3% | — | KB 308290 (%CSTP) |
| CPU limit throttling | ≥ 1% | — | KB 308290 (%MLMTD) |
| Disk latency | ≥ 25 ms | ≥ 50 ms | KB 308290 (25 ms) |
| Balloon / swapped memory | ≥ 1 MB | swapping in now | unsourced default |
| Host CPU / memory | ≥ 90% / ≥ 95% | — | unsourced default |
| Cluster load at N-1 | ≥ 80% | > 100% | unsourced default |
| vCenter 6.x/7.x | past EoGS | — | vSphere 7 EoGS 2025-10-02 (KB 415405) |

Conflicting sources worth naming when relevant: storage latency 10 ms (KB
1008205) vs 25 ms (KB 308290) vs 50 ms (vCheck); certificate warnings 30 / 42 /
60 days.

## What `get_health_summary` does NOT see

- Per-partition VCSA disk use (only a storage colour) → SSH `df -h` / `df -i`.
- ESXi logs (vmkernel, hostd, vobd), esxtop-only metrics.
- Performance contention → `find_contention`. Block path loss → `get_storage_paths`.
  Cluster headroom → `get_cluster_capacity`.
- Firewall drops (use panos), array faults (use HPE-MSA), backup job state (use vbr).

## Known noisy states

- Backup-named snapshots ("VEEAM BACKUP TEMPORARY SNAPSHOT") are normal *during*
  a job; a leftover one after the job is a problem.
- A proxy VM holding another VM's disk is normal during a HotAdd job.
- Some alarms (certain HA / certificate alarms) stay triggered after the cause
  clears — confirm the entity's current state before calling it an outage.
- vCLS VMs are system VMs: never "idle", never reclaimable.
