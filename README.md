# node804-vcenter (vcenter-mcp)

A read-first MCP server for VMware vCenter / vSphere, shaped around the work
admins actually do rather than around the API: a problems-only morning health
check, snapshot and consolidation trouble after Veeam backups, full datastores,
host Not Responding, VCSA appliance problems, certificate and license expiry,
RVTools-style inventory, and "who did what" history.

Built on [`node804-mcp-toolkit`](https://pypi.org/project/node804-mcp-toolkit/)
for RBAC modes, JSONL audit, verify-by-default TLS, and lean responses.

**Status: beta, read-only.** Automated tests use mocked pyVmomi objects and a
mocked REST API; use against a live vCenter has been limited. See "Verify on a
real vCenter" below before relying on it.

## Tools (28, all read)

| Group | Tool | What it answers |
|---|---|---|
| Meta | `server_status`, `list_vcenters`, `check_connectivity` | Posture; targets; SOAP + REST login, privilege probe, "role at wrong scope" warning |
| Health | `get_health_summary` | **First call.** Problems only: alarms, hosts, clusters/HA, datastores, snapshots, VCSA, certificates, licenses, EoGS |
| | `get_alarms`, `get_appliance_health`, `get_expirations` | Detail for each health area |
| Inventory | `search_vms`, `get_vm_details`, `list_hosts`, `get_host_details`, `list_datastores` | RVTools-style rows with moref / instance UUID / NAA join keys |
| Troubleshooting | `find_contention`, `get_performance` | Who is short of CPU, memory or disk now; one VM or host over time (CPU ready / co-stop % per vCPU, latency, with the interval and statistics level) |
| | `get_storage_paths`, `get_datastore_backing` | Dead, single or uneven paths; datastore ↔ NAA/LUN or NFS export ↔ host mounts and paths |
| Capacity | `list_clusters`, `get_cluster_capacity` | HA/DRS settings; load now (N) and with the largest host lost (N-1) |
| | `check_maintenance_readiness` | Can each running VM leave this host? Names each blocker, and what it did not check |
| Audits | `audit_vms` | VM hygiene: Tools, connected media, limits, old hardware, orphaned VMs |
| | `audit_host_config` | ESXi hardening (vSphere 8 Security Configuration Guide), and settings that differ between hosts of a cluster |
| | `find_reclaimable_capacity` | Powered-off VMs, old snapshots, empty datastores, oversized VMs (candidates, from history) |
| | `get_lifecycle_compliance` | Do hosts match their cluster's vLCM image? Reads the last check, never starts one |
| | `audit_permissions` | Administrator grants, risky and unused roles, and whether this server's own account can write |
| Other | `get_properties` | Named vSphere API properties no other tool returns; credentials are withheld |
| History | `get_snapshot_audit`, `query_events`, `list_tasks` | Veeam-aware snapshot audit (backup-named snapshots, proxies holding foreign disks); events with retention edge; tasks |

What makes it different from the community vCenter MCP servers:

- **Problems-only rollup** with the threshold *and its source* on every finding.
- **Explicit uncertainty**: `error`, `partial` (permission gaps), `unavailable`
  (endpoint missing), `checks_failed`, `truncated`, `oldest_event_available`.
- **Session handling**: lazy connect, idle probe, re-login on `NotAuthenticated`
  / HTTP 401, reconnect on transport errors, 503 backoff.
- **Bulk reads** through ContainerView + `RetrievePropertiesEx` with narrow
  property sets and paging.
- **Untrusted text quarantine**: annotations, snapshot descriptions and event
  messages come back under `*_untrusted` keys.
- **Join keys** for the other servers: datastore NAA ↔ MSA WWN, VM moref/UUID ↔
  Veeam, UTC times ↔ PAN-OS / MSA / switch logs.

## Install

Published on PyPI as [`node804-vcenter`](https://pypi.org/project/node804-vcenter/).
Requires Python 3.13 or newer. The `vcenter-mcp` package on PyPI is an unrelated
project.

### With pip

In the folder where you want to keep the server:

```powershell
py -3.13 -m venv .venv
.venv\Scripts\python -m pip install node804-vcenter
```

On macOS or Linux:

```bash
python3.13 -m venv .venv
.venv/bin/python -m pip install node804-vcenter
```

The commands below use the Windows path `.venv\Scripts\`; on macOS and Linux use
`.venv/bin/`.

To upgrade, stop the MCP client that runs the server, then:

```powershell
.venv\Scripts\python -m pip install --upgrade node804-vcenter
```

### With uv

```powershell
uv tool install --python 3.13 node804-vcenter
```

This puts `node804-vcenter` and `node804-vcenter-setup` in uv's tool folder. If
they aren't found, run `uv tool update-shell` and open a new terminal. Leave off
the `.venv\Scripts\` prefix in the commands below. Upgrade with
`uv tool upgrade node804-vcenter`.

## vCenter service account

Create a dedicated account (e.g. `svc-mcp-ro@vsphere.local`) and give it the
built-in **Read-only** role at the **vCenter root with "Propagate to children"**.
`check_connectivity` warns when login works but no hosts are visible (role
assigned at the wrong scope).

Appliance health, services, backup and vCenter certificate checks use the REST
API. If the read-only account gets HTTP 403 on those, the summary lists them
under `unavailable` / `checks_failed` and its status is `incomplete`, never
`healthy`. Which extra privileges they need is still to be confirmed.

The built-in Read-only role cannot read licenses. Without the
`Global.Licenses` privilege, `get_expirations` still returns certificates and
lists licenses under `unavailable`, and the health summary stays `incomplete`.
To include license expiry, clone the role and add that privilege; it is not a
read-only privilege, so decide whether that suits your environment.

`get_lifecycle_compliance` probably also needs a vSphere Lifecycle Manager read
privilege; without it, clusters are listed under `unavailable`. This is not confirmed.

## Configure

### Recommended: setup command

Works for one vCenter or several. It asks for the password and stores it in the
OS keychain (Windows Credential Manager, macOS Keychain, or Linux Secret
Service), never in a file:

```powershell
.venv\Scripts\node804-vcenter-setup add prod vcenter.example.local --username svc-mcp-ro@vsphere.local
.venv\Scripts\node804-vcenter-setup test prod
```

If several vCenters share one login, set it once and leave it off each `add`:

```powershell
.venv\Scripts\node804-vcenter-setup defaults --username svc-mcp-ro@vsphere.local --password
.venv\Scripts\node804-vcenter-setup add prod vcenter.example.local
.venv\Scripts\node804-vcenter-setup add dr vcenter-dr.example.local
```

`list` shows the targets and where each password comes from; `remove <name>`
deletes a target and its stored password; `add <name> <host> --password`
replaces a password. `--password` takes no value: it always prompts. If the
command isn't found, use `.venv\Scripts\python -m vcenter_mcp.setup`. Restart the server after
a change.

Hosts and usernames are saved in `~/.config/vcenter-mcp/vcenters.json`, which
you can also edit by hand:

```json
{
  "defaults": {"username": "svc-mcp-ro@vsphere.local"},
  "vcenters": [{"name": "prod", "host": "vcenter.example.local"}]
}
```

Passwords use the keychain service `vcenter-mcp`, with the target name (or
`__default__` for the shared one) as the account, so
`keyring set vcenter-mcp prod` works too. For each target the server tries its
own password, then the shared one, then the `VCENTER_PASSWORD` environment
variable. A target with none is skipped; `list_vcenters` shows it under
`skipped`.

A `password` placed in `vcenters.json` is moved to the keychain the next time
the server starts. On a machine with no keychain (such as a headless Linux
server), use `VCENTER_PASSWORD`; the setup command will not save a password in
plain text.

### Alternative: environment variables (one vCenter)

Used only when `vcenters.json` provides no usable target. The keychain is **not**
read in this setup, so all three variables are required:

```powershell
$env:VCENTER_HOST = "vcenter.example.local"
$env:VCENTER_USERNAME = "svc-mcp-ro@vsphere.local"
$env:VCENTER_PASSWORD = "..."
```

### TLS and other settings

TLS is verified by default. Trust the VMCA root instead of turning verification
off: download `https://<vcenter>/certs/download.zip`, extract the root `.crt`
(PEM) and set `VCENTER_TLS_CA` to its path.

| Var | Purpose |
|---|---|
| `VCENTER_MODE` | RBAC mode (default `read`; this build registers no writes) |
| `VCENTER_AUDIT_LOG` | JSONL audit log path. Records host and VM names and IPs: keep it out of source control |
| `VCENTER_TLS_VERIFY` / `VCENTER_TLS_CA` | TLS verification / custom CA bundle |
| `VCENTER_CONFIG` | Path to vcenters.json |
| `VCENTER_API_TIMEOUT` | Request timeout seconds (default 60) |
| `VCENTER_PC_PAGE_SIZE` | PropertyCollector page size (default 250) |
| `VCENTER_TH_<NAME>` | Threshold overrides, e.g. `VCENTER_TH_SNAPSHOT_WARN_DAYS=7` |

## MCP client config

Use the full path to the Python in the `.venv` you installed into:

```json
{
  "mcpServers": {
    "vcenter": {
      "command": "C:\\path\\to\\.venv\\Scripts\\python.exe",
      "args": ["-m", "vcenter_mcp"],
      "env": {"VCENTER_AUDIT_LOG": "C:\\path\\to\\vcenter-audit.jsonl"}
    }
  }
}
```

If you installed with uv, set `command` to `node804-vcenter` and leave out
`args`. If the client can't find it, use the full path to the program in the
folder that `uv tool dir --bin` prints.

The `vsphere-engineer` skill holds the playbooks (morning check,
snapshot consolidation, datastore full, cert/license expiry, host not
responding) and the health model / tool map references. It is in `skills/` in the
repository, and is installed with the package under
`.venv\Lib\site-packages\vcenter_mcp\skills\`.

## Verify on a real vCenter

1. `check_connectivity` — SOAP and REST both `ok`, visible host/VM counts right.
2. `get_health_summary` — compare against the vSphere Client: triggered alarms,
   datastore free %, snapshots, host states.
3. `get_appliance_health` and `get_expirations` — note anything under
   `unavailable` (REST paths or privileges that differ on your build).
4. `get_snapshot_audit` during and after a Veeam job.
5. `query_events hours=24` — check `oldest_event_available` and that times are UTC.
6. `get_performance` on a busy VM: compare CPU ready % with the vSphere Client's
   real-time chart (ms ÷ 20,000 × 100 ÷ vCPUs), then `hours=24` for history.
7. `find_contention`: note any counter always listed under `unavailable`.
8. `get_storage_paths verbose=true` and `get_datastore_backing`: compare path
   counts and NAA IDs with the host's Storage Devices page.
9. `get_cluster_capacity`, and `check_maintenance_readiness` on a host you are
   about to patch: compare with what DRS actually does.
10. `audit_vms` and `audit_host_config`: check a few findings per group in the vSphere
    Client, and that an unset syslog server is reported.
11. `find_reclaimable_capacity`: compare a VM's `peak_pct` with its monthly or weekly chart.
12. `get_lifecycle_compliance`: compare with the cluster's Updates tab. The tests use
    mocked REST replies, so note any cluster that is wrongly `unavailable`.
13. `audit_permissions verbose=true`: compare with Administration > Access Control. Note
    whether global permissions appear.

## Development

From a clone of the repository:

```powershell
py -3.13 scripts/bootstrap.py
.venv\Scripts\python scripts/check.py
```

`scripts/bootstrap.py` creates `.venv`, installs the locked dependencies and starts
the server once to prove it works. `scripts/check.py` runs lint, format, type checks, tests, a secret scan, a
dependency vulnerability audit (needs internet access) and size limits without
changing any files. CI runs the same command. Project rules are in [AGENTS.md](https://github.com/Node804/node804-vcenter-mcp/blob/main/AGENTS.md).
