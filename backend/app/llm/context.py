"""Build the grounded context (incident + detections + sample evidence + sources) shared by all analyzers."""
from __future__ import annotations

import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Incident, LogEvent

_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def clean(text: str | None, limit: int = 200) -> str | None:
    if text is None:
        return None
    return _CTRL.sub("", str(text))[:limit]


def build_context(db: Session, incident: Incident, max_events_per_detection: int = 8) -> dict:
    dets = []
    for d in sorted(incident.detections, key=lambda x: x.window_start):
        ids = d.evidence_event_ids[:max_events_per_detection] + (d.evidence_event_ids[-2:] if len(d.evidence_event_ids) > max_events_per_detection else [])
        events = list(db.scalars(select(LogEvent).where(LogEvent.id.in_(ids)).order_by(LogEvent.timestamp, LogEvent.id)))
        dets.append({
            "rule_id": d.rule_id, "rule_name": d.rule_name, "severity": d.severity.value,
            "base_severity": d.base_severity.value, "src_ip": d.src_ip, "username": d.username,
            "window_start": d.window_start.isoformat(), "window_end": d.window_end.isoformat(),
            "event_count": d.event_count, "threshold": d.threshold, "observed": d.observed,
            "reasoning": d.reasoning, "severity_calculation": d.severity_calculation, "mitre": d.mitre_hints,
            "evidence_events_sample": [{
                "id": e.id, "time": e.timestamp.isoformat(), "src_ip": e.src_ip, "dst_ip": e.dst_ip,
                "dst_port": e.dst_port, "username": e.username, "host": e.host, "event_type": e.event_type,
                "outcome": e.outcome.value, "bytes_sent": e.bytes_sent, "message": clean(e.message),
            } for e in events],
        })
    return {
        "incident_id": incident.public_id, "category": incident.category, "severity": incident.severity.value,
        "status": incident.status.value, "source_ip": incident.source_ip, "description": incident.description,
        "detections": dets,
    }


def retrieval_query(ctx: dict) -> str:
    parts = [ctx["category"], ctx["description"]]
    for d in ctx["detections"]:
        parts += [d["rule_name"], *d["mitre"], d["reasoning"][:200]]
    return " ".join(parts)
