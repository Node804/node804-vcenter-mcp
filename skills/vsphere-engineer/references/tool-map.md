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
| `get_snapshot_audit` | Snapshots, consolidation-needed, backup-named, VMs holding foreign disks |
| `query_events` | Events in a required window; who did what; retention edge |
| `list_tasks` | Running / failed / recent tasks with user and error |

Shared params: `verbose`, `fields`, `pattern`, `pagination` (limit/offset; a
`next_offset` appears when more rows exist).

## Join keys to the other MCP servers

| From vcenter | To | Key |
|---|---|---|
| `list_datastores` → `naa_extents` (naa.600c0ff…) | HPE-MSA `get_volumes` / `get_maps` | NAA ID ↔ volume WWN (strip `naa.`, compare case-insensitively) |
| VM `moref` / `instance_uuid` | vbr `list_protected_objects`, `list_restore_points` | Veeam keys vSphere VMs on moref + vCenter |
| `get_snapshot_audit` VM, proxy VM | vbr `list_sessions`, `get_session_failure_details`, `list_proxies` | VM name / moref, time window |
| Host name / management IP, event times (UTC) | panos `get_traffic_logs`, `test_security_policy_match` (UDP 902, 123) | IP + UTC time |
| `get_host_details` pNIC MACs | FS-Switch `get_mac_table`, `get_lldp_neighbors` | MAC |
| Event times (UTC) | HPE-MSA `get_events`, FS-Switch `get_logs` | UTC timestamp window |
