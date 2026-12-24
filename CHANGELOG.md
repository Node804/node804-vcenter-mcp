# Changelog

## 0.1.0 — unreleased

- Phase 0: session manager (SOAP + REST, re-login, reconnect, 503 backoff), target config (file + keychain + env), bulk PropertyCollector reads, name cache.
- Phase 1: 15 read tools (health summary, alarms, appliance, expirations, VM/host/datastore inventory, snapshot audit, events, tasks), server instructions, vsphere-engineer skill.
- `get_expirations` returns certificates when the account cannot read licenses; licenses are listed under `unavailable`.
- `get_health_summary` reports `incomplete`, never `healthy`, when anything is `unavailable`, no hosts are visible, or the alarm list is withheld.
- `node804-vcenter-setup` manages targets (`add`, `defaults`, `list`, `test`, `remove`) and stores passwords in the OS keychain. Plaintext passwords in `vcenters.json` are moved there on load.
