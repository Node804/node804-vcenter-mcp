# Tool map

| Tool | Use for |
|---|---|
| `server_status` | Mode, TLS, audit, session state, thresholds (no network) |
| `list_vcenters` | Configured targets; names for `vcenter=` |
| `check_connectivity` | Login over SOAP + REST, privilege probe, visible host/VM counts |
| `get_health_summary` | **First call.** Problems-only rollup across alarms, hosts, clusters, datastores, snapshots, VCSA, certificates, licenses |
| `get_alarms` | Triggered alarms detail (`include_acknowledged`, `status`) |
| `get_appliance_health` | VCSA colours, stopped services, backup schedule/last job, version, NTP |
| `get_expirations` | Certificates + licenses with days left (`within_days`) |
| `search_vms` | VM inventory with server-side filters (power, host, cluster, datastore, guest OS, Tools issues) |
| `get_vm_details` | One VM: disks, NICs, media, devices, snapshots, Tools, CBT, limits, guest disks |
| `list_hosts` / `get_host_details` | Host inventory / one host: NTP + clock drift, SSH, lockdown, pNICs, sensors |
| `list_datastores` | Capacity, free %, provisioned %, NAA extents (`below_free_pct`) |
| `find_contention` | "VMs are slow": every powered-on VM and host, last minutes, real-time data (`cluster`, `host`, `minutes`) |
| `get_performance` | One VM or host over `hours`: ready / co-stop % per vCPU, latency, balloon, swap; states interval and stats level |
| `get_storage_paths` | Dead / single / uneven block paths (`host`, `datastore`, `verbose` for every LUN) |
| `get_datastore_backing` | Datastore → NAA, LUN number, array model or NFS export → host mounts; also takes a `naa.` ID |
| `list_clusters` | HA, admission control, DRS, size, status |
| `get_cluster_capacity` | Load at N and N-1 (`host_failures` for more) |
| `check_maintenance_readiness` | Blockers and warnings before a host enters maintenance mode |
| `audit_vms` | VM hygiene, grouped by check (`cluster`, `check` to page one) |
| `audit_host_config` | ESXi hardening and `drift_*` between hosts of a cluster (`cluster`, `check`) |
| `find_reclaimable_capacity` | Storage, CPU and memory candidates over `days` of history (`cluster`, `check`) |
| `get_lifecycle_compliance` | Last vLCM image compliance result per cluster |
| `audit_permissions` | Administrator grants and risky roles; `verbose` for every assignment |
| `get_properties` | Last resort: named API properties no other tool returns |
| `get_snapshot_audit` | Snapshots, consolidation-needed, backup-named, VMs holding foreign disks |
| `query_events` | Events in a required window; who did what; retention edge |
| `list_tasks` | Running / failed / recent tasks with user and error |

Shared params: `verbose`, `fields`, `pattern`, `pagination` (limit/offset; a
`next_offset` appears when more rows exist).

## Join keys to the other MCP servers

| From vcenter | To | Key |
|---|---|---|
| `list_datastores` → `naa_extents` (naa.600c0ff…) | HPE-MSA `get_volumes` / `get_maps` | NAA ID ↔ volume WWN (strip `naa.`, compare case-insensitively) |
| `get_datastore_backing` with `datastore=naa.…` | from HPE-MSA `get_volumes` | Volume WWN → datastore and hosts |
| VM `moref` / `instance_uuid` | vbr `list_protected_objects`, `list_restore_points` | Veeam keys vSphere VMs on moref + vCenter |
| `get_snapshot_audit` VM, proxy VM | vbr `list_sessions`, `get_session_failure_details`, `list_proxies` | VM name / moref, time window |
| Host name / management IP, event times (UTC) | panos `get_traffic_logs`, `test_security_policy_match` (UDP 902, 123) | IP + UTC time |
| `get_host_details` pNIC MACs | FS-Switch `get_mac_table`, `get_lldp_neighbors` | MAC |
| Event times (UTC) | HPE-MSA `get_events`, FS-Switch `get_logs` | UTC timestamp window |
