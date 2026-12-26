"""VM hygiene checks for ``audit_vms``. Pure functions over property rows."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from typing import Any

from pyVmomi import vim

from ..thresholds import SOURCES, TH, Thresholds
from .audit import Audit, Rule, Rules
from .collect import enum_str

HYGIENE_VM_PROPS = (
    "name",
    "config.template",
    "config.version",
    "config.guestId",
    "config.hardware.device",
    "config.cpuAllocation",
    "config.memoryAllocation",
    "guest.guestId",
    "guest.toolsRunningStatus",
    "guest.toolsVersionStatus2",
    "runtime.powerState",
    "runtime.connectionState",
    "runtime.host",
    "runtime.question",
    "runtime.toolsInstallerMounted",
)

NOT_CHECKED = (
    "backup coverage (compare with the backup server)",
    "whether a CPU or memory limit was set on purpose",
    "advanced VM options (extraConfig), which can hold secrets",
    "free space inside guests (get_vm_details)",
)

Device = vim.vm.device
_LEGACY_NICS = (Device.VirtualE1000, Device.VirtualE1000e, Device.VirtualPCNet32)

_TOOLS_VERSION = {
    "guestToolsNotInstalled": "tools_missing",
    "guestToolsTooOld": "tools_unsupported",
    "guestToolsBlacklisted": "tools_unsupported",
    "guestToolsNeedUpgrade": "tools_outdated",
    "guestToolsSupportedOld": "tools_outdated",
}


def hygiene_rules(th: Thresholds = TH) -> Rules:
    return {
        "connection_state": Rule("warning", "VM is connected (not orphaned or inaccessible)"),
        "waiting_for_answer": Rule("warning", "no VM is stopped on an unanswered question"),
        "tools_missing": Rule("warning", "a running VM has VMware Tools"),
        "tools_not_running": Rule("warning", "VMware Tools is running in a running VM"),
        "tools_unsupported": Rule("warning", "the VMware Tools version is supported"),
        "tools_installer_mounted": Rule("warning", "no VMware Tools installer left mounted"),
        "media_connected": Rule("warning", "no CD or floppy connected: it can block vMotion"),
        "cpu_limit": Rule("warning", "no CPU limit: it throttles even on an idle host"),
        "memory_limit": Rule("warning", "no memory limit: it forces ballooning and swapping"),
        "tools_outdated": Rule("info", "VMware Tools is current"),
        "legacy_nic": Rule("info", "VMXNET3 instead of an emulated adapter (E1000, PCnet)"),
        "nic_disconnected": Rule("info", "network adapters of a running VM are connected"),
        "old_hardware": Rule(
            "info", f"virtual hardware >= vmx-{th.vm_hardware_min:g} ({SOURCES['vm_hardware']})"
        ),
        "guest_os_mismatch": Rule("info", "configured guest OS matches what Tools reports"),
        "duplicate_name": Rule("info", "VM names are unique"),
    }


_REQUIRED = {
    "config.version": "hardware version",
    "config.hardware.device": "devices",
    "config.cpuAllocation": "CPU limit",
    "config.memoryAllocation": "memory limit",
}
_REQUIRED_RUNNING = {
    "guest.toolsRunningStatus": "Tools state",
    "guest.toolsVersionStatus2": "Tools version",
}


def _hardware_version(raw: dict[str, Any]) -> int | None:
    text = str(raw.get("config.version") or "").removeprefix("vmx-")
    return int(text) if text.isdigit() else None


def _check_config(vm: dict[str, Any], audit: Audit, th: Thresholds) -> None:
    version = _hardware_version(vm)
    if version is not None and version < th.vm_hardware_min:
        audit.add("old_hardware", vm, vm["config.version"])
    for path, check, unit in (
        ("config.cpuAllocation", "cpu_limit", "MHz"),
        ("config.memoryAllocation", "memory_limit", "MB"),
    ):
        limit = getattr(vm.get(path), "limit", None)
        if limit is not None and limit >= 0:
            audit.add(check, vm, f"limit {limit} {unit}")


def _check_devices(vm: dict[str, Any], audit: Audit, running: bool) -> None:
    found: dict[str, list[str]] = defaultdict(list)
    for d in vm.get("config.hardware.device") or []:
        label = getattr(getattr(d, "deviceInfo", None), "label", None) or type(d).__name__
        label = str(label).rsplit(".", 1)[-1]
        connected = getattr(getattr(d, "connectable", None), "connected", None)
        if isinstance(d, (Device.VirtualCdrom, Device.VirtualFloppy)) and connected:
            found["media_connected"].append(label)
        if isinstance(d, _LEGACY_NICS):
            found["legacy_nic"].append(label)
        if isinstance(d, Device.VirtualEthernetCard) and running and connected is False:
            found["nic_disconnected"].append(label)
    for check, labels in found.items():
        audit.add(check, vm, ", ".join(labels))


def _check_running(vm: dict[str, Any], audit: Audit) -> None:
    if vm.get("runtime.question") is not None:
        audit.add("waiting_for_answer", vm, "open the VM in the vSphere Client to see the question")
    version = enum_str(vm.get("guest.toolsVersionStatus2"))
    if version in _TOOLS_VERSION:
        audit.add(_TOOLS_VERSION[version], vm, version)
    state = enum_str(vm.get("guest.toolsRunningStatus"))
    if state == "guestToolsNotRunning" and version != "guestToolsNotInstalled":
        audit.add("tools_not_running", vm, None)
    configured, reported = vm.get("config.guestId"), vm.get("guest.guestId")
    if configured and reported and configured != reported:
        audit.add("guest_os_mismatch", vm, f"configured {configured}, Tools reports {reported}")


def _check_unread(vm: dict[str, Any], audit: Audit, running: bool) -> None:
    wanted = _REQUIRED | (_REQUIRED_RUNNING if running else {})
    lost = [label for path, label in wanted.items() if vm.get(path) is None]
    if vm.get("config.version") is not None and _hardware_version(vm) is None:
        lost.append("hardware version")
    if lost:
        audit.gap(vm.get("name") or vm["moref"], f"Could not read its {', '.join(lost)}.")


def _check_vm(vm: dict[str, Any], audit: Audit, th: Thresholds) -> None:
    state = enum_str(vm.get("runtime.connectionState"))
    if state is not None and state != "connected":
        audit.add("connection_state", vm, state)
    power = enum_str(vm.get("runtime.powerState"))
    if state is None or power is None:
        audit.gap(vm.get("name") or vm["moref"], "Its connection or power state is unknown.")
    running = power == "poweredOn"
    if vm.get("runtime.toolsInstallerMounted"):
        audit.add("tools_installer_mounted", vm, None)
    _check_config(vm, audit, th)
    _check_devices(vm, audit, running)
    if running:
        _check_running(vm, audit)
    _check_unread(vm, audit, running)


def analyze_vms(vms: Iterable[dict[str, Any]], audit: Audit, th: Thresholds = TH) -> None:
    by_name: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for vm in vms:
        _check_vm(vm, audit, th)
        by_name[str(vm.get("name") or "").lower()].append(vm)
    for name, same in by_name.items():
        if name and len(same) > 1:
            for vm in same:
                audit.add("duplicate_name", vm, f"{len(same)} VMs share this name")


__all__ = ["HYGIENE_VM_PROPS", "NOT_CHECKED", "analyze_vms", "hygiene_rules"]
