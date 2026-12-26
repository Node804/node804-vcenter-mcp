"""Performance counters: interval choice, queries, unit conversion and contention rules.

vCenter returns raw integers that are easy to misread:

* ``summation`` CPU counters (ready, co-stop) are milliseconds *per sample*, so the
  same value means 15x less in a 5-minute rollup than in a 20-second sample. They
  are divided by the sample's own interval and by the vCPU count (KB 306576).
* Percent counters are hundredths of a percent.
* ``-1`` means "no sample".

Real-time data holds every counter for about an hour. History holds only counters
at or below the interval's statistics level. A counter that was not collected is
reported as unavailable, never as zero.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from pyVmomi import vim, vmodl

from ..thresholds import SOURCES, TH, Thresholds
from .collect import iso, moref
from .health import Problem, _p

REALTIME_SECONDS = 20
REALTIME_HOURS = 1.0
REALTIME_BATCH = 50
HISTORY_MAX_METRICS = 64
"""Lowest default of ``config.vpxd.stats.maxQueryMetrics`` (64 before vCenter 6.5, then 256)."""


@dataclass(frozen=True)
class Metric:
    key: str
    counter: str
    unit: str
    per_device: bool = False


VM_METRICS = (
    Metric("cpu_usage_pct", "cpu.usage.average", "percent"),
    Metric("cpu_ready_pct", "cpu.ready.summation", "share"),
    Metric("cpu_costop_pct", "cpu.costop.summation", "share"),
    Metric("cpu_limited_pct", "cpu.maxlimited.summation", "share"),
    Metric("cpu_latency_pct", "cpu.latency.average", "percent"),
    Metric("mem_usage_pct", "mem.usage.average", "percent"),
    Metric("mem_latency_pct", "mem.latency.average", "percent"),
    Metric("mem_balloon_mb", "mem.vmmemctl.average", "kb_to_mb"),
    Metric("mem_swapped_mb", "mem.swapped.average", "kb_to_mb"),
    Metric("mem_swap_in_kbps", "mem.swapinRate.average", "raw"),
    Metric("disk_read_latency_ms", "virtualDisk.totalReadLatency.average", "raw", True),
    Metric("disk_write_latency_ms", "virtualDisk.totalWriteLatency.average", "raw", True),
)
HOST_METRICS = (
    Metric("cpu_usage_pct", "cpu.usage.average", "percent"),
    Metric("mem_usage_pct", "mem.usage.average", "percent"),
    Metric("mem_balloon_mb", "mem.vmmemctl.average", "kb_to_mb"),
    Metric("mem_swapped_mb", "mem.swapused.average", "kb_to_mb"),
    Metric("mem_swap_in_kbps", "mem.swapinRate.average", "raw"),
    Metric("disk_max_latency_ms", "disk.maxTotalLatency.latest", "raw"),
    Metric("disk_device_latency_ms", "disk.deviceLatency.average", "raw", True),
    Metric("disk_kernel_latency_ms", "disk.kernelLatency.average", "raw", True),
)

CONTENTION_VM_KEYS = frozenset(
    {
        "cpu_ready_pct",
        "cpu_costop_pct",
        "cpu_limited_pct",
        "mem_balloon_mb",
        "mem_swapped_mb",
        "mem_swap_in_kbps",
        "disk_read_latency_ms",
        "disk_write_latency_ms",
    }
)
CONTENTION_HOST_KEYS = frozenset(
    {"cpu_usage_pct", "mem_usage_pct", "mem_swap_in_kbps", "disk_max_latency_ms"}
)


@dataclass(frozen=True)
class Interval:
    name: str
    seconds: int
    level: int | None
    """Statistics level collected; None = real-time, where every counter exists."""

    def describe(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "seconds": self.seconds,
            "stats_level": "all" if self.level is None else self.level,
        }


REALTIME = Interval("Real-time", REALTIME_SECONDS, None)


def choose_interval(historical: Iterable[Any], hours: float, end_hours_ago: float) -> Any:
    """Finest interval that still retains the whole window; None when nothing does."""
    reach = hours + end_hours_ago
    if reach <= REALTIME_HOURS:
        return REALTIME
    fits = [h for h in historical if h.enabled and h.length >= reach * 3600]
    if not fits:
        return None
    best = min(fits, key=lambda h: h.samplingPeriod)
    return Interval(str(best.name), int(best.samplingPeriod), int(best.level))


def convert(unit: str, value: float, *, interval: int, vcpus: int | None) -> float:
    """Raw counter value to the unit in the metric's name."""
    if unit == "share":
        if not vcpus:
            raise ValueError("a per-vCPU share needs the vCPU count")
        return value / (interval * 1000) * 100 / vcpus
    if unit == "percent":
        return value / 100
    if unit == "kb_to_mb":
        return value / 1024
    return float(value)


@dataclass
class Sampled:
    """What came back for one entity."""

    metrics: dict[str, dict[str, Any]] = field(default_factory=dict)
    silent: dict[str, list[str]] = field(default_factory=dict)
    """Devices with no samples, by metric, where another device had some."""
    first: datetime | None = None
    last: datetime | None = None


@dataclass
class Plan:
    """Counters to ask for, and why the others cannot be asked for."""

    ids: dict[int, Metric]
    unavailable: list[dict[str, str]]


def plan_query(counters: Iterable[Any], metrics: Sequence[Metric], interval: Interval) -> Plan:
    by_name = {f"{c.groupInfo.key}.{c.nameInfo.key}.{c.rollupType}": c for c in counters}
    ids: dict[int, Metric] = {}
    unavailable = []
    for m in metrics:
        info = by_name.get(m.counter)
        if info is None:
            unavailable.append({"item": m.key, "reason": f"This vCenter has no {m.counter}."})
            continue
        needs = (getattr(info, "perDeviceLevel", None) if m.per_device else None) or info.level
        if interval.level is not None and needs > interval.level:
            unavailable.append(
                {
                    "item": m.key,
                    "reason": f"{m.counter} needs statistics level {needs}; '{interval.name}' "
                    f"collects level {interval.level}. Real-time (last hour) has it.",
                }
            )
            continue
        ids[int(info.key)] = m
    return Plan(ids, unavailable)


def _reduce(result: Any, plan: Plan, vcpus: int | None) -> Sampled:
    info = list(result.sampleInfo or [])
    out = Sampled(
        first=info[0].timestamp if info else None, last=info[-1].timestamp if info else None
    )
    by_metric: dict[str, dict[str, Any]] = {}
    for series in result.value or []:
        metric = plan.ids.get(series.id.counterId)
        if metric is not None:
            by_metric.setdefault(metric.key, {})[series.id.instance or ""] = series.value or []
    for metric in plan.ids.values():
        found = by_metric.get(metric.key, {})
        if metric.unit == "share" and not vcpus:
            continue
        if metric.per_device and len(found) > 1:
            found.pop("", None)  # the aggregate would hide or repeat the worst device
        stats = {inst: _stats(metric, inst, vals, info, vcpus) for inst, vals in found.items()}
        sampled = [s for s in stats.values() if s is not None]
        if sampled:
            out.metrics[metric.key] = max(sampled, key=lambda s: s["avg"])
            if silent := sorted(inst for inst, s in stats.items() if s is None):
                out.silent[metric.key] = silent
    return out


def _stats(
    metric: Metric, instance: str, values: Sequence[int], info: list[Any], vcpus: int | None
) -> dict[str, Any] | None:
    points = [
        (convert(metric.unit, v, interval=s.interval, vcpus=vcpus), s.timestamp)
        for v, s in zip(values, info, strict=False)
        if v >= 0
    ]
    if not points:
        return None
    peak = max(points, key=lambda p: p[0])
    out: dict[str, Any] = {
        "avg": round(sum(p[0] for p in points) / len(points), 2),
        "max": round(peak[0], 2),
        "max_at": iso(peak[1]),
        "latest": round(points[-1][0], 2),
        "samples": len(points),
    }
    if instance:
        out["device"] = instance
    return out


def missing_metrics(plan: Plan, sampled: Sampled, vcpus: int | None) -> list[Metric]:
    """Metrics asked for that returned nothing. One vCPU cannot co-stop, so that is no gap."""
    return [
        m
        for m in plan.ids.values()
        if m.key not in sampled.metrics and not (m.key == "cpu_costop_pct" and vcpus == 1)
    ]


def query(
    si: Any,
    targets: Sequence[tuple[Any, int | None]],
    plan: Plan,
    interval: Interval,
    start: datetime,
    end: datetime,
) -> dict[str, Sampled]:
    """Query ``(entity, vcpus)`` targets. Entities with no data are absent from the result."""
    if not plan.ids:
        return {}
    pm = si.content.perfManager
    ids = [
        vim.PerformanceManager.MetricId(counterId=k, instance="*" if m.per_device else "")
        for k, m in plan.ids.items()
    ]
    vcpus = {moref(obj): n for obj, n in targets}

    def fetch(batch: Sequence[Any]) -> list[Any]:
        specs = [
            vim.PerformanceManager.QuerySpec(
                entity=obj,
                startTime=start,
                endTime=end,
                metricId=ids,
                intervalId=interval.seconds,
                format="normal",
            )
            for obj in batch
        ]
        try:
            return list(pm.QueryPerf(querySpec=specs) or [])
        except vmodl.fault.ManagedObjectNotFound:
            # One entity was deleted since the inventory read: keep the others.
            if len(batch) == 1:
                return []
            half = len(batch) // 2
            return fetch(batch[:half]) + fetch(batch[half:])

    size = REALTIME_BATCH if interval.level is None else max(1, HISTORY_MAX_METRICS // len(ids))
    objs = [obj for obj, _ in targets]
    out: dict[str, Sampled] = {}
    for i in range(0, len(objs), size):
        for result in fetch(objs[i : i + size]):
            ref = moref(result.entity) or ""
            sampled = _reduce(result, plan, vcpus.get(ref))
            if sampled.metrics:
                out[ref] = sampled
    return out


def window(si: Any, hours: float, end_hours_ago: float) -> tuple[datetime, datetime]:
    """Start and end on vCenter's own clock."""
    end = si.CurrentTime() - timedelta(hours=end_hours_ago)
    return end - timedelta(hours=hours), end


def analyze_performance(rows: list[dict[str, Any]], th: Thresholds = TH) -> list[Problem]:
    """``rows``: name, moref, kind ("vm" | "host"), metrics. Rules apply to the average."""
    disk = (th.disk_latency_warn_ms, th.disk_latency_crit_ms, "disk_latency")
    swap = (None, th.mem_swap_in_crit_kbps, "memory_pressure")
    rules: dict[str, dict[str, tuple[float | None, float | None, str]]] = {
        "vm": {
            "cpu_ready_pct": (th.cpu_ready_warn_pct, th.cpu_ready_crit_pct, "cpu_ready"),
            "cpu_costop_pct": (th.cpu_costop_warn_pct, None, "cpu_costop"),
            "cpu_limited_pct": (th.cpu_limited_warn_pct, None, "cpu_limited"),
            "mem_balloon_mb": (th.mem_balloon_warn_mb, None, "memory_pressure"),
            "mem_swapped_mb": (th.mem_swapped_warn_mb, None, "memory_pressure"),
            "mem_swap_in_kbps": swap,
            "disk_read_latency_ms": disk,
            "disk_write_latency_ms": disk,
        },
        "host": {
            "cpu_usage_pct": (th.host_cpu_warn_pct, None, "host_load"),
            "mem_usage_pct": (th.host_memory_warn_pct, None, "host_load"),
            "mem_swap_in_kbps": swap,
            "disk_max_latency_ms": disk,
        },
    }
    out = []
    for row in rows:
        kind = row["kind"]
        for key, (warn, crit, source) in rules[kind].items():
            stat = row["metrics"].get(key)
            if stat is None:
                continue
            if crit is not None and stat["avg"] >= crit:
                severity, limit = "critical", crit
            elif warn is not None and stat["avg"] >= warn:
                severity, limit = "warning", warn
            else:
                continue
            out.append(
                _p(
                    severity,
                    "performance",
                    f"{'VM' if kind == 'vm' else 'Host'} {row['name']}: {key} averages "
                    f"{stat['avg']:g} (peak {stat['max']:g})",
                    entity=row["name"],
                    moref=row["moref"],
                    evidence={"metric": key, **stat, "host": row.get("host")},
                    rule=f"average >= {limit:g} ({SOURCES[source]})",
                    next_tool="get_performance",
                )
            )
    return out


__all__ = [
    "CONTENTION_HOST_KEYS",
    "CONTENTION_VM_KEYS",
    "HOST_METRICS",
    "REALTIME",
    "VM_METRICS",
    "Interval",
    "Metric",
    "Plan",
    "Sampled",
    "analyze_performance",
    "choose_interval",
    "convert",
    "missing_metrics",
    "plan_query",
    "query",
    "window",
]
