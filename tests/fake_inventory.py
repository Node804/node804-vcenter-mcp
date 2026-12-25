"""A fake vCenter that answers property reads by type, object and requested path."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from pyVmomi import vim, vmodl

from vcenter_mcp import server
from vcenter_mcp.tools import _common
from vcenter_mcp.vsphere.inventory import NAME_CACHE

from .conftest import FakeView, obj_content

NOW = datetime(2026, 11, 26, 12, 0, tzinfo=UTC)


class Inventory:
    """Objects and their properties; unset paths are omitted, denied ones go to missingSet."""

    def __init__(self) -> None:
        self.objects: dict[str, tuple[Any, dict[str, Any], set[str]]] = {}
        self.requested: list[str] = []
        self.perf: Any = SimpleNamespace(
            perfCounter=[], historicalInterval=[], QueryPerf=lambda querySpec: []
        )

    def add(self, obj: Any, props: dict[str, Any], denied: tuple[str, ...] = ()) -> Any:
        self.objects[obj._moId] = (obj, props, set(denied))
        return obj

    def _content(self, moid: str, paths: list[str]) -> Any:
        obj, props, denied = self.objects[moid]
        return obj_content(
            obj,
            {p: props[p] for p in paths if p in props and p not in denied},
            [(p, vim.fault.NoPermission()) for p in paths if p in denied],
        )

    def RetrievePropertiesEx(self, specs: Any, options: Any) -> Any:
        found = []
        for spec in specs:
            wanted = spec.propSet[0]
            paths = list(wanted.pathSet)
            self.requested += paths
            targets = [o.obj for o in spec.objectSet]
            if isinstance(targets[0], vim.view.ContainerView):
                ids = [k for k, (o, _, _) in self.objects.items() if isinstance(o, wanted.type)]
            else:
                ids = [t._moId for t in targets]
                if any(i not in self.objects for i in ids):
                    raise vmodl.fault.ManagedObjectNotFound()
            found += [self._content(i, paths) for i in ids]
        return SimpleNamespace(objects=found, token=None)

    def si(self) -> Any:
        content = SimpleNamespace(
            propertyCollector=self,
            rootFolder=object(),
            viewManager=SimpleNamespace(CreateContainerView=lambda **kw: FakeView("view-1")),
            perfManager=self.perf,
        )
        return SimpleNamespace(content=content, _stub=None, CurrentTime=lambda: NOW)


class DirectClient:
    target = SimpleNamespace(name="t")

    def __init__(self, inventory: Inventory) -> None:
        self._si = inventory.si()

    def soap(self, fn: Any) -> Any:
        return fn(self._si)


def use(monkeypatch: pytest.MonkeyPatch, inventory: Inventory) -> None:
    NAME_CACHE.clear()
    client = DirectClient(inventory)
    monkeypatch.setattr(_common, "get_client", lambda name, *, tls: client)


async def call(name: str, **kwargs: Any) -> Any:
    _content, structured = await server.mcp.call_tool(name, kwargs)
    return structured.get("result", structured)


# --- Performance --------------------------------------------------------------


class FakePerf:
    """PerformanceManager with real-time and historical data.

    ``data`` maps (moref, counter name, instance) to a list of raw samples.
    """

    def __init__(
        self,
        data: dict[tuple[str, str, str], list[int]],
        counters: dict[str, tuple[int, int]],
        level: int = 1,
    ) -> None:
        self.data = data
        self.names = {i: name for i, name in enumerate(counters, 1)}
        self.queries: list[list[Any]] = []
        self.gone: set[str] = set()
        self.perfCounter = []
        for i, name in self.names.items():
            group, metric, rollup = name.split(".")
            agg, dev = counters[name]
            self.perfCounter.append(
                SimpleNamespace(
                    key=i,
                    groupInfo=SimpleNamespace(key=group),
                    nameInfo=SimpleNamespace(key=metric),
                    rollupType=rollup,
                    level=agg,
                    perDeviceLevel=dev,
                )
            )
        self.historicalInterval = [
            SimpleNamespace(name=n, samplingPeriod=p, length=length, level=level, enabled=True)
            for n, p, length in (
                ("Past day", 300, 86400),
                ("Past week", 1800, 604800),
                ("Past month", 7200, 2592000),
                ("Past year", 86400, 31536000),
            )
        ]

    def QueryPerf(self, querySpec: Any) -> Any:
        self.queries.append(list(querySpec))
        out = []
        for spec in querySpec:
            moid = spec.entity._moId
            if moid in self.gone:
                raise vmodl.fault.ManagedObjectNotFound()
            series = []
            for metric in spec.metricId:
                for (ref, counter, inst), values in self.data.items():
                    if (
                        ref == moid
                        and counter == self.names[metric.counterId]
                        and metric.instance in ("*", inst)
                    ):
                        series.append(
                            SimpleNamespace(
                                id=SimpleNamespace(counterId=metric.counterId, instance=inst),
                                value=values,
                            )
                        )
            if not series:
                continue
            n = max(len(s.value) for s in series)
            info = [
                SimpleNamespace(
                    interval=spec.intervalId,
                    timestamp=NOW - timedelta(seconds=spec.intervalId * (n - 1 - i)),
                )
                for i in range(n)
            ]
            out.append(SimpleNamespace(entity=spec.entity, sampleInfo=info, value=series))
        return out


# --- Hosts, clusters, VMs -----------------------------------------------------

GIB = 1024**3


def host_props(name: str, parent: Any = None, **extra: Any) -> dict[str, Any]:
    return {
        "name": name,
        "parent": parent,
        "runtime.connectionState": "connected",
        "runtime.inMaintenanceMode": False,
        "summary.hardware.numCpuCores": 10,
        "summary.hardware.cpuMhz": 1000,
        "summary.hardware.cpuModel": "Xeon",
        "summary.hardware.memorySize": 100 * GIB,
        "summary.quickStats.overallCpuUsage": 4000,
        "summary.quickStats.overallMemoryUsage": 40 * 1024,
        "vm": [],
        **extra,
    }


def vm_props(name: str, host: Any, **extra: Any) -> dict[str, Any]:
    return {
        "name": name,
        "runtime.host": host,
        "runtime.powerState": "poweredOn",
        "runtime.connectionState": "connected",
        "config.hardware.numCPU": 2,
        "config.hardware.memoryMB": 8192,
        "config.memoryAllocation.reservation": 0,
        "runtime.toolsInstallerMounted": False,
        "config.template": False,
        **extra,
    }
