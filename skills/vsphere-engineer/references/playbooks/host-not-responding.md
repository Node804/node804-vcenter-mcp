# Playbook — host Not Responding / Disconnected

## Steps

1. `list_hosts` — confirm state. `notResponding` vs `disconnected` lead to
   different causes (see `../health-model.md`).
2. **disconnected** → `get_expirations` first (expired license disconnects
   hosts). Then `query_events entity=<host moref> entity_type=host hours=24` for
   who disconnected it.
3. **notResponding** → timeline: `query_events entity=<host> entity_type=host
   hours=24`. A host that drops and reconnects on a ~60 s rhythm usually means
   UDP 902 (host → vCenter heartbeat) is being dropped.
   - If the panos server is connected: `test_security_policy_match` for UDP 902
     from the host management IP to the vCenter IP, and `get_traffic_logs` for
     denies in the same UTC window.
4. `get_host_details` once it is reachable: clock drift (NTP problems break
   auth and STS), services (hostd/vpxa), sensors.
5. Physical / network: FS-Switch `get_interfaces` / `get_logs` for the host's
   uplinks (match pNIC MACs via `get_mac_table`).

## Report

State, most likely cause with evidence (event timeline, firewall result,
license), what you couldn't check (hostd/vpxa logs need SSH), next action.
