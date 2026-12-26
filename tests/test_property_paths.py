"""Every property path the performance, storage, cluster and audit tools request must exist in the vSphere API types."""

from __future__ import annotations

from typing import Any

import pytest
from pyVmomi import vim

from vcenter_mcp.tools.performance import VM_PERF_PROPS
from vcenter_mcp.vsphere import clusters, host_config, reclaim, storage, vm_hygiene
from vcenter_mcp.vsphere.inventory import CLUSTER_PROPS

CASES = [
    (vim.VirtualMachine, VM_PERF_PROPS),
    (vim.VirtualMachine, clusters.CAPACITY_VM_PROPS),
    (vim.VirtualMachine, clusters.MAINTENANCE_VM_PROPS),
    (vim.HostSystem, clusters.MAINTENANCE_HOST_PROPS),
    (vim.HostSystem, storage.HOST_STORAGE_PROPS),
    (vim.VirtualMachine, vm_hygiene.HYGIENE_VM_PROPS),
    (vim.VirtualMachine, reclaim.RECLAIM_VM_PROPS),
    (vim.HostSystem, host_config.HOST_CONFIG_PROPS),
    (vim.Datastore, (*reclaim.RECLAIM_DATASTORE_PROPS, "summary.multipleHostAccess")),
    (vim.ClusterComputeResource, CLUSTER_PROPS),
    (
        vim.Datastore,
        ("info", "host", "summary.type", "summary.capacity", "summary.freeSpace"),
    ),
]


@pytest.mark.parametrize(
    ("obj_type", "path"), [(t, p) for t, paths in CASES for p in paths], ids=str
)
def test_path_exists(obj_type: Any, path: str) -> None:
    current = obj_type
    for part in path.split("."):
        props = {p.name: p.type for p in current._GetPropertyList()}
        assert part in props, f"{path}: {current.__name__} has no {part}"
        current = props[part]
