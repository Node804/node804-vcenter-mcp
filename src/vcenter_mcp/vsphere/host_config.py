"""ESXi hardening and drift for ``audit_host_config``. Pure functions over property rows.

Hardening values come from Broadcom's vSphere 8 Security Configuration Guide (SCG,
8.0 Update 3 baseline). Its priority sets the severity: P0/P1 = warning, P2 = info.

Host advanced options can hold secrets, so only the options named here are ever returned.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from typing import Any

from .audit import Audit, Rule, Rules
from .collect import enum_str, moref

HOST_CONFIG_PROPS = (
    "name",
    "parent",
    "runtime.connectionState",
    "summary.config.product.version",
    "summary.config.product.build",
    "config.option",
    "config.service.service",
    "config.dateTimeInfo",
    "config.lockdownMode",
    "config.network.dnsConfig",
    "config.network.vswitch",
    "config.network.portgroup",
    "config.network.proxySwitch",
)

NOT_CHECKED = (
    "distributed switch and port group security policies",
    "ESXi firewall rules, SSH daemon settings, password rules and local accounts",
    "whether the clock is really in sync (get_host_details shows drift)",
    "whether the syslog server receives anything",
    "missing patches (get_lifecycle_compliance)",
)

_SCG = "vSphere 8 Security Configuration Guide"


def _scg(severity: str, text: str) -> Rule:
    return Rule(severity, f"{text} ({_SCG})")


def _same(severity: str, what: str) -> Rule:
    return Rule(severity, f"{what} the same on every host of a cluster")


HOST_RULES: Rules = {
    "lockdown_off": _scg("warning", "lockdown mode is normal or strict"),
    "time": _scg("warning", "time servers are set and the time service runs and starts with host"),
    "syslog": _scg("warning", "Syslog.global.logHost names a remote log server"),
    "shell_timeout": _scg(
        "warning", "ESXiShellInteractiveTimeOut is 1-900 s and ESXiShellTimeOut is 1-600 s"
    ),
    "switch_security": _scg(
        "warning",
        "standard switches and port groups reject promiscuous mode, MAC changes, forged transmits",
    ),
    "drift_build": _same("warning", "ESXi build is"),
    "drift_time": _same("warning", "time servers are"),
    "drift_port_group": _same("warning", "standard port groups and VLANs are"),
    "drift_switch": _same("warning", "virtual switches and MTU are"),
    "drift_datastore": _same("warning", "shared datastores are mounted"),
    "ssh_on": _scg("info", "SSH is stopped and started manually"),
    "shell_on": _scg("info", "ESXi Shell is stopped and started manually"),
    "account_lockout": _scg("info", "AccountLockFailures is 1-5 and AccountUnlockTime >= 900 s"),
    "console_timeout": _scg("info", "DcuiTimeOut is 1-600 s"),
    "shell_warning_hidden": _scg("info", "SuppressShellWarning is 0"),
    "mob_on": _scg("info", "the managed object browser is off"),
    "page_sharing": _scg("info", "Mem.ShareForceSalting is 2"),
    "drift_dns": _same("info", "DNS servers are"),
    "drift_service": _same("info", "SSH, Shell and time service startup are"),
    "drift_lockdown": _same("info", "lockdown mode is"),
    "drift_option": _same("info", "audited advanced options are"),
}


def _outside(low: int, high: float) -> Callable[[Any], bool]:
    return lambda v: not low <= int(v) <= high


_OPTIONS: dict[str, tuple[str, Callable[[Any], bool]]] = {
    "Syslog.global.logHost": ("syslog", lambda v: str(v).strip().lower() in ("", "<none>")),
    "UserVars.ESXiShellInteractiveTimeOut": ("shell_timeout", _outside(1, 900)),
    "UserVars.ESXiShellTimeOut": ("shell_timeout", _outside(1, 600)),
    "Security.AccountLockFailures": ("account_lockout", _outside(1, 5)),
    "Security.AccountUnlockTime": ("account_lockout", _outside(900, float("inf"))),
    "UserVars.DcuiTimeOut": ("console_timeout", _outside(1, 600)),
    "UserVars.SuppressShellWarning": ("shell_warning_hidden", _outside(0, 0)),
    "Config.HostAgent.plugins.solo.enableMob": ("mob_on", lambda v: str(v).lower() != "false"),
    "Mem.ShareForceSalting": ("page_sharing", _outside(2, 2)),
}
"""Option -> (check, whether a value breaks it)."""

_SERVICES = {"TSM-SSH": "ssh_on", "TSM": "shell_on"}


def _options(host: dict[str, Any]) -> dict[str, Any]:
    return {o.key: o.value for o in host.get("config.option") or [] if o.key in _OPTIONS}


def _services(host: dict[str, Any]) -> dict[str, Any]:
    return {s.key: s for s in host.get("config.service.service") or []}


def _time_setup(host: dict[str, Any]) -> tuple[str, list[str]]:
    """The time service's key and its servers."""
    info = host.get("config.dateTimeInfo")
    ptp = enum_str(getattr(info, "systemClockProtocol", None)) == "ptp"
    servers = getattr(getattr(info, "ntpConfig", None), "server", None) or []
    return "ptpd" if ptp else "ntpd", sorted(str(s) for s in servers)


# --- Hardening ----------------------------------------------------------------


def _harden_options(host: dict[str, Any], audit: Audit) -> list[str]:
    """Check the named options; return those that are missing or unreadable."""
    values, lost = _options(host), []
    bad: dict[str, list[str]] = defaultdict(list)
    for key, (check, breaks) in _OPTIONS.items():
        try:
            if values.get(key) is None:
                lost.append(key)
            elif breaks(values[key]):
                bad[check].append(f"{key} = {values[key] if values[key] != '' else 'not set'}")
        except (TypeError, ValueError):
            lost.append(key)
    for check, details in bad.items():
        audit.add(check, host, ", ".join(details))
    return lost


def _harden_services(host: dict[str, Any], audit: Audit) -> list[str]:
    services, lost = _services(host), []
    for key, check in _SERVICES.items():
        s = services.get(key)
        if s is None:
            lost.append(f"service {key}")
        elif s.running or s.policy != "off":
            state = "running" if s.running else "stopped"
            audit.add(check, host, f"{state}, startup policy '{s.policy}'")
    if host.get("config.dateTimeInfo") is None:
        return [*lost, "time configuration"]
    key, servers = _time_setup(host)
    service = services.get(key)
    if service is None:
        return [*lost, f"service {key}"]
    wrong = []
    if key == "ntpd" and not servers:
        wrong.append("no NTP servers")
    if not service.running:
        wrong.append(f"{key} is stopped")
    if service.policy != "on":
        wrong.append(f"{key} startup policy is '{service.policy}'")
    if wrong:
        audit.add("time", host, ", ".join(wrong))
    return lost


def _allowed(policy: Any) -> list[str]:
    """What a security policy accepts. None is inherited and judged on the switch."""
    security = getattr(policy, "security", None)
    names = {
        "allowPromiscuous": "promiscuous mode",
        "macChanges": "MAC changes",
        "forgedTransmits": "forged transmits",
    }
    return [label for attr, label in names.items() if getattr(security, attr, None)]


def _harden_network(host: dict[str, Any], audit: Audit) -> None:
    found = []
    for sw in host.get("config.network.vswitch") or []:
        if allowed := _allowed(sw.spec.policy):
            found.append(f"switch {sw.name} accepts {', '.join(allowed)}")
    for pg in host.get("config.network.portgroup") or []:
        if allowed := _allowed(pg.spec.policy):
            found.append(f"port group {pg.spec.name} accepts {', '.join(allowed)}")
    if found:
        more = f" (+{len(found) - 5} more)" if len(found) > 5 else ""
        audit.add("switch_security", host, "; ".join(found[:5]) + more)


def analyze_hardening(host: dict[str, Any], audit: Audit) -> None:
    lost = _harden_options(host, audit) + _harden_services(host, audit)
    _harden_network(host, audit)
    mode = enum_str(host.get("config.lockdownMode"))
    if mode is None:
        lost.append("lockdown mode")
    elif mode == "lockdownDisabled":
        audit.add("lockdown_off", host, None)
    # A host always has DNS settings, so without them its network was not readable.
    if host.get("config.network.dnsConfig") is None:
        lost.append("network configuration")
    if host.get("summary.config.product.build") is None:
        lost.append("build")
    if lost:
        audit.gap(host.get("name") or host["moref"], f"Could not read its {', '.join(lost)}.")


# --- Drift --------------------------------------------------------------------

Setting = tuple[str, str]
"""(check, label)"""

ABSENT = "missing"


def _network_settings(host: dict[str, Any]) -> dict[Setting, str]:
    out: dict[Setting, str] = {}
    for sw in host.get("config.network.vswitch") or []:
        out["drift_switch", f"switch {sw.name}"] = f"MTU {sw.mtu or sw.spec.mtu or 'default'}"
    for sw in host.get("config.network.proxySwitch") or []:
        out["drift_switch", f"distributed switch {sw.dvsName}"] = f"MTU {sw.mtu or 'default'}"
    for pg in host.get("config.network.portgroup") or []:
        out["drift_port_group", f"port group {pg.spec.name}"] = f"VLAN {pg.spec.vlanId}"
    return out


def _settings(host: dict[str, Any]) -> dict[Setting, str]:
    """Everything compared between hosts. A value that was not readable is left out."""
    out = _network_settings(host)
    dns = host.get("config.network.dnsConfig")
    if dns is not None:
        out["drift_dns", "DNS servers"] = ", ".join(dns.address or []) or "none"
    if host.get("config.dateTimeInfo") is not None:
        out["drift_time", "time servers"] = ", ".join(_time_setup(host)[1]) or "none"
    build = host.get("summary.config.product.build")
    if build is not None:
        version = host.get("summary.config.product.version") or "ESXi"
        out["drift_build", "build"] = f"{version} build {build}"
    mode = enum_str(host.get("config.lockdownMode"))
    if mode is not None:
        out["drift_lockdown", "lockdown mode"] = mode
    services = _services(host)
    for key in (*_SERVICES, "ntpd"):
        if key in services:
            out["drift_service", f"{key} startup policy"] = str(services[key].policy)
    for key, value in _options(host).items():
        out["drift_option", key] = str(value)
    return out


def _mounts(hosts: list[dict[str, Any]], datastores: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Per host moref, the shared datastores it mounts."""
    out: dict[str, dict[Setting, str]] = {h["moref"]: {} for h in hosts}
    for ds in datastores:
        if ds.get("summary.multipleHostAccess"):
            for mount in ds.get("host") or []:
                ref = moref(mount.key)
                if ref in out:
                    label = f"datastore {ds.get('name') or ds['moref']}"
                    out[ref]["drift_datastore", label] = "mounted"
    return out


def _can_be_absent(check: str, host: dict[str, Any]) -> bool:
    """Whether a setting that is not there is really missing, not just unreadable."""
    if check == "drift_datastore":
        return True
    in_network = check in ("drift_port_group", "drift_switch")
    return in_network and host.get("config.network.dnsConfig") is not None


def analyze_drift(
    cluster: str, hosts: list[dict[str, Any]], datastores: list[dict[str, Any]], audit: Audit
) -> None:
    """Compare the hosts of one cluster with the value that most of them share."""
    mounts = _mounts(hosts, datastores)
    settings = {h["moref"]: _settings(h) | mounts[h["moref"]] for h in hosts}
    for setting in sorted({s for found in settings.values() for s in found}):
        check, label = setting
        values = {
            h["moref"]: settings[h["moref"]].get(setting, ABSENT)
            for h in hosts
            if setting in settings[h["moref"]] or _can_be_absent(check, h)
        }
        ranked = Counter(values.values()).most_common()
        if len(ranked) < 2:
            continue
        # Without a majority nothing says which value is right, so every host is listed.
        usual = ranked[0][0] if ranked[0][1] * 2 > len(values) else None
        for h in hosts:
            value = values.get(h["moref"])
            if value is None or value == usual:
                continue
            against = f"most hosts: {usual}" if usual else "no majority"
            audit.add(check, h, f"{label}: {value} ({against})", cluster=cluster)


__all__ = [
    "HOST_CONFIG_PROPS",
    "HOST_RULES",
    "NOT_CHECKED",
    "analyze_drift",
    "analyze_hardening",
]
