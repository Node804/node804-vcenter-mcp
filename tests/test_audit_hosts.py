"""audit_host_config: hardening rules, drift inside a cluster, and unknown data."""

from __future__ import annotations

from types import SimpleNamespace as NS
from typing import Any

import pytest
from pyVmomi import vim

from .fake_inventory import Inventory, call, host_props, use

CLUSTER = vim.ClusterComputeResource("domain-c1")
OPTIONS = {
    "Security.AccountLockFailures": 5,
    "Security.AccountUnlockTime": 900,
    "UserVars.ESXiShellInteractiveTimeOut": 900,
    "UserVars.ESXiShellTimeOut": 600,
    "UserVars.DcuiTimeOut": 600,
    "UserVars.SuppressShellWarning": 0,
    "Config.HostAgent.plugins.solo.enableMob": False,
    "Mem.ShareForceSalting": 2,
    "Syslog.global.logHost": "ssl://log.test:1514",
}


def security(promiscuous: bool | None = False, mac: bool | None = False) -> Any:
    return NS(security=NS(allowPromiscuous=promiscuous, macChanges=mac, forgedTransmits=mac))


def group(name: str, vlan: int = 10, policy: Any = None) -> Any:
    return NS(spec=NS(name=name, vlanId=vlan, policy=policy or security(None, None)))


def service(key: str, running: bool, policy: str) -> Any:
    return NS(key=key, running=running, policy=policy)


def hardened(
    name: str, options: dict[str, Any] | None = None, parent: Any = CLUSTER, **extra: Any
) -> dict[str, Any]:
    values = OPTIONS | (options or {})
    return host_props(
        name,
        parent,
        **{
            "summary.config.product.version": "8.0.3",
            "summary.config.product.build": "100",
            "config.option": [NS(key=k, value=v) for k, v in values.items() if v is not None],
            "config.service.service": [
                service("TSM-SSH", False, "off"),
                service("TSM", False, "off"),
                service("ntpd", True, "on"),
            ],
            "config.dateTimeInfo": NS(
                systemClockProtocol="ntp", ntpConfig=NS(server=["ntp1", "ntp2"])
            ),
            "config.lockdownMode": "lockdownNormal",
            "config.network.dnsConfig": NS(address=["dns1"]),
            "config.network.vswitch": [
                NS(name="vSwitch0", mtu=1500, spec=NS(mtu=1500, policy=security()))
            ],
            "config.network.portgroup": [group("Servers")],
            **extra,
        },
    )


def inventory(*hosts: dict[str, Any], denied: tuple[str, ...] = ()) -> Inventory:
    inv = Inventory()
    refs = [inv.add(vim.HostSystem(f"host-{i}"), props, denied) for i, props in enumerate(hosts, 1)]
    inv.add(CLUSTER, {"name": "CL", "host": refs})
    return inv


def by_check(out: dict[str, Any]) -> dict[str, list[str]]:
    return {g["check"]: [i["name"] for i in g["items"]] for g in out["findings"]}


async def test_hardened_and_equal(monkeypatch: pytest.MonkeyPatch) -> None:
    use(monkeypatch, inventory(hardened("esx1"), hardened("esx2")))
    out = await call("audit_host_config")
    assert out["status"] == "no_findings", out["findings"]
    assert out["checked"] == {"hosts": 2, "clusters_compared": 1}


@pytest.mark.parametrize(
    ("change", "check", "severity"),
    [
        ({"config.lockdownMode": "lockdownDisabled"}, "lockdown_off", "warning"),
        ({"config.dateTimeInfo": NS(systemClockProtocol="ntp", ntpConfig=None)}, "time", "warning"),
        ({"options": {"Syslog.global.logHost": ""}}, "syslog", "warning"),
        ({"options": {"Syslog.global.logHost": "<none>"}}, "syslog", "warning"),
        ({"options": {"Security.AccountLockFailures": 0}}, "account_lockout", "info"),
        ({"options": {"Security.AccountUnlockTime": 60}}, "account_lockout", "info"),
        ({"options": {"UserVars.ESXiShellTimeOut": 0}}, "shell_timeout", "warning"),
        ({"options": {"UserVars.ESXiShellInteractiveTimeOut": 0}}, "shell_timeout", "warning"),
        ({"options": {"Config.HostAgent.plugins.solo.enableMob": True}}, "mob_on", "info"),
        ({"options": {"Mem.ShareForceSalting": 0}}, "page_sharing", "info"),
        (
            {
                "config.network.vswitch": [
                    NS(name="vSwitch0", mtu=1500, spec=NS(mtu=1500, policy=security(True)))
                ]
            },
            "switch_security",
            "warning",
        ),
        (
            {"config.network.portgroup": [group("Servers", policy=security(None, True))]},
            "switch_security",
            "warning",
        ),
    ],
)
async def test_hardening(
    monkeypatch: pytest.MonkeyPatch, change: dict[str, Any], check: str, severity: str
) -> None:
    use(monkeypatch, inventory(hardened("esx1", parent=None, **change)))
    out = await call("audit_host_config")
    assert by_check(out) == {check: ["esx1"]}
    assert out["findings"][0]["severity"] == severity
    assert "Security Configuration Guide" in out["findings"][0]["rule"]


async def test_running_shells_and_stopped_ntp(monkeypatch: pytest.MonkeyPatch) -> None:
    services = [
        service("TSM-SSH", True, "on"),
        service("TSM", False, "on"),
        service("ntpd", False, "on"),
    ]
    use(monkeypatch, inventory(hardened("a", parent=None, **{"config.service.service": services})))
    assert set(by_check(await call("audit_host_config"))) == {"ssh_on", "shell_on", "time"}


async def test_drift_names_the_odd_host(monkeypatch: pytest.MonkeyPatch) -> None:
    odd = {
        "summary.config.product.build": "99",
        "config.network.portgroup": [group("Servers", 20)],
        "config.network.dnsConfig": NS(address=["dns9"]),
    }
    inv = inventory(hardened("esx1"), hardened("esx2"), hardened("esx3", **odd))
    refs = [vim.HostSystem(f"host-{i}") for i in (1, 2)]
    inv.add(
        vim.Datastore("datastore-1"),
        {"name": "DS", "summary.multipleHostAccess": True, "host": [NS(key=h) for h in refs]},
    )
    use(monkeypatch, inv)
    out = await call("audit_host_config")
    drift = ("drift_build", "drift_port_group", "drift_dns", "drift_datastore")
    assert by_check(out) == {check: ["esx3"] for check in drift}
    build = next(g for g in out["findings"] if g["check"] == "drift_build")["items"][0]
    assert build["cluster"] == "CL" and "99" in build["detail"] and "100" in build["detail"]


async def test_missing_port_group_and_ties(monkeypatch: pytest.MonkeyPatch) -> None:
    use(monkeypatch, inventory(hardened("a"), hardened("b", **{"config.network.portgroup": []})))
    out = await call("audit_host_config")
    assert by_check(out) == {"drift_port_group": ["a", "b"]}  # no majority: both are shown


async def test_only_named_options_are_returned(monkeypatch: pytest.MonkeyPatch) -> None:
    hosts = [
        hardened("a", {"Custom.siteOption": "private-value-a", "Mem.ShareForceSalting": 0}),
        hardened("b", {"Custom.siteOption": "private-value-b"}),
    ]
    use(monkeypatch, inventory(*hosts))
    assert "private-value" not in str(await call("audit_host_config"))


async def test_unknown_is_incomplete(monkeypatch: pytest.MonkeyPatch) -> None:
    use(monkeypatch, inventory(hardened("a", **{"runtime.connectionState": "notResponding"})))
    out = await call("audit_host_config")
    assert out["status"] == "incomplete" and out["checked"]["hosts"] == 0
    use(monkeypatch, inventory(hardened("a", {"Syslog.global.logHost": None})))
    out = await call("audit_host_config")
    assert out["status"] == "incomplete" and "logHost" in out["unavailable"][0]["reason"]
    use(monkeypatch, inventory(hardened("a"), denied=("config.option",)))
    out = await call("audit_host_config")
    assert out["status"] == "incomplete" and out["partial"] is True
    use(monkeypatch, Inventory())
    assert (await call("audit_host_config"))["status"] == "incomplete"


async def test_hidden_cluster_member_is_a_gap(monkeypatch: pytest.MonkeyPatch) -> None:
    inv = inventory(hardened("a"))
    inv.objects["domain-c1"][1]["host"].append(vim.HostSystem("host-77"))
    use(monkeypatch, inv)
    out = await call("audit_host_config", cluster="CL")
    assert out["status"] == "incomplete" and "host-77" in out["unavailable"][0]["item"]


async def test_cluster_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    inv = inventory(hardened("in"))
    off = {"config.lockdownMode": "lockdownDisabled"}
    inv.add(vim.HostSystem("host-9"), hardened("out", parent=None, **off))
    use(monkeypatch, inv)
    assert (await call("audit_host_config", cluster="CL"))["status"] == "no_findings"
    assert (await call("audit_host_config"))["status"] == "findings"
