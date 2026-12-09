"""Detection framework: Finding, Rule base class and burst-finding helpers.

Everything here is deterministic. A rule looks at normalised LogEvents and either returns
Findings (each carrying the exact evidence event IDs, thresholds, observed values and a
human-readable reasoning string) or nothing. No LLM is involved at any point.
"""
from __future__ import annotations

import hashlib
import ipaddress
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import ClassVar, Literal

from app.core.enums import LogType, Severity
from app.models import LogEvent

_INTERNAL_NETS = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
              "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128")
]


def is_internal_ip(ip: str | None) -> bool:
    """True for RFC1918 / loopback / link-local. (Python's is_private also covers the RFC 5737
    documentation ranges used by the demo data as 'attackers', so we do not use it.)"""
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _INTERNAL_NETS)


def is_external_ip(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not is_internal_ip(ip)


@dataclass
class Finding:
    rule_id: str
    rule_name: str
    category: str
    base_severity: Severity
    severity: Severity
    src_ip: str | None
    username: str | None
    window_start: datetime
    window_end: datetime
    event_count: int
    threshold: dict
    observed: dict
    reasoning: str
    severity_calculation: list[dict]
    evidence_event_ids: list[int]
    mitre_hints: list[str]
    entity: str  # stable identity used in the dedupe key, e.g. "203.0.113.50|admin"

    def dedupe_key(self, dataset_id: int) -> str:
        raw = f"{dataset_id}|{self.rule_id}|{self.entity}|{self.window_start.isoformat()}"
        return hashlib.sha256(raw.encode()).hexdigest()


class SeverityBuilder:
    """Records every step from base severity to final severity (the 'severity_calculation')."""

    def __init__(self, base: Severity, reason: str):
        self.current = base
        self.base = base
        self.steps = [{"step": "base", "severity": base.value, "reason": reason}]

    def escalate(self, reason: str, levels: int = 1) -> None:
        new = self.current.escalate(levels)
        self.steps.append({"step": "escalation", "severity": new.value, "reason": reason})
        self.current = new

    def note(self, reason: str) -> None:
        self.steps.append({"step": "no_change", "severity": self.current.value, "reason": reason})


class Rule:
    id: ClassVar[str]
    name: ClassVar[str]
    category: ClassVar[str]
    log_types: ClassVar[tuple[LogType, ...]]
    mitre: ClassVar[list[str]] = []

    def evaluate(self, events: Sequence[LogEvent]) -> list[Finding]:  # pragma: no cover - interface
        raise NotImplementedError

    # convenience used by subclasses
    def finding(self, *, events: Sequence[LogEvent], sev: SeverityBuilder, threshold: dict,
                observed: dict, reasoning: str, entity: str, src_ip: str | None,
                username: str | None) -> Finding:
        ordered = sorted(events, key=lambda e: (e.timestamp, e.id))
        return Finding(
            rule_id=self.id, rule_name=self.name, category=self.category,
            base_severity=sev.base, severity=sev.current, src_ip=src_ip, username=username,
            window_start=ordered[0].timestamp, window_end=ordered[-1].timestamp,
            event_count=len(ordered), threshold=threshold, observed=observed,
            reasoning=reasoning, severity_calculation=sev.steps,
            evidence_event_ids=[e.id for e in ordered], mitre_hints=list(self.mitre), entity=entity,
        )


def group_by(events: Sequence[LogEvent], key: Callable[[LogEvent], object]) -> dict:
    out: dict = {}
    for e in events:
        k = key(e)
        if k is None or (isinstance(k, tuple) and any(p is None for p in k)):
            continue
        out.setdefault(k, []).append(e)
    for v in out.values():
        v.sort(key=lambda e: (e.timestamp, e.id))
    return out


def find_bursts(
    events: Sequence[LogEvent],
    window_seconds: float,
    threshold: float,
    metric: Literal["count", "distinct", "sum"] = "count",
    key: Callable[[LogEvent], object] | None = None,
    weight: Callable[[LogEvent], float] | None = None,
) -> list[list[LogEvent]]:
    """Find bursts in time-sorted events.

    A burst starts at the first sliding window of `window_seconds` whose metric reaches
    `threshold` (count of events, number of distinct `key` values, or sum of `weight`).
    It then extends while consecutive events are no more than `window_seconds` apart, so one
    sustained attack yields ONE burst rather than many overlapping ones.
    """
    evs = list(events)
    n = len(evs)
    ts = [e.timestamp.timestamp() for e in evs]
    bursts: list[list[LogEvent]] = []
    i = 0
    while i < n:
        counts: Counter = Counter()
        total = 0.0
        left = i
        hit = None
        for right in range(i, n):
            if metric == "distinct":
                counts[key(evs[right])] += 1
            elif metric == "sum":
                total += weight(evs[right]) or 0
            while ts[right] - ts[left] > window_seconds:
                if metric == "distinct":
                    k = key(evs[left])
                    counts[k] -= 1
                    if counts[k] <= 0:
                        del counts[k]
                elif metric == "sum":
                    total -= weight(evs[left]) or 0
                left += 1
            value = (right - left + 1) if metric == "count" else (len(counts) if metric == "distinct" else total)
            if value >= threshold:
                hit = (left, right)
                break
        if hit is None:
            break
        end = hit[1]
        while end + 1 < n and ts[end + 1] - ts[end] <= window_seconds:
            end += 1
        bursts.append(evs[hit[0]: end + 1])
        i = end + 1
    return bursts


def fmt_ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
