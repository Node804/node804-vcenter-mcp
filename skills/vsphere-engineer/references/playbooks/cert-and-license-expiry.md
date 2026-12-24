# Playbook — certificate and license expiry

Rare, but each one takes out the management plane:

- **STS signing certificate** expired → nobody can log in to vCenter. It can
  expire with no alarm (KB 316619), sometimes ~2 years after deployment.
- **Machine SSL** expired → browser/API TLS errors, solutions fail to connect.
- **ESXi host certificate** expired → host may disconnect from vCenter.
- **License** expired → hosts go *Disconnected* (KB 416814); VMs keep running
  but cannot be managed or powered on via vCenter.

## Steps

1. `get_expirations within_days=90`.
2. Anything under `unavailable` is **unknown**, not fine — say which items
   couldn't be read and why (often a 403: the service account lacks the
   certificate-management read privilege).
3. For licenses, note `assigned_to` (which hosts/vCenter break) and whether it
   is an evaluation license still in use.

## Recommend

- STS: follow Broadcom KB 316619 / the `fixsts` procedure (admin action, needs
  SSH and a snapshot of the VCSA first).
- Machine SSL / ESXi: renew via the vSphere Client certificate management or
  `certificate-manager`; vCenter 8.0U3h+/VCF 9.0.2+ can auto-renew.
- Licenses: apply the renewed key before expiry; under VCF 9 also check the
  180-day usage-report requirement.
