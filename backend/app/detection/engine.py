"""Run the deterministic rule set over a list of events."""
from __future__ import annotations

from collections.abc import Sequence

from app.core.enums import LogType
from app.detection.base import Finding, Rule
from app.detection.rules import ALL_RULES
from app.models import LogEvent


def run_rules(events: Sequence[LogEvent], log_type: LogType | None = None, rules: Sequence[Rule] | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for rule in rules or ALL_RULES:
        if log_type is not None and log_type not in rule.log_types:
            continue
        findings.extend(rule.evaluate(events))
    findings.sort(key=lambda f: (f.window_start, f.rule_id))
    return findings


def rule_catalog() -> list[dict]:
    return [
        {"id": r.id, "name": r.name, "category": r.category, "log_types": [t.value for t in r.log_types], "mitre": r.mitre}
        for r in ALL_RULES
    ]
