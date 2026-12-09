"""Persist detections and correlate them into incidents."""
from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.enums import IncidentStatus, Severity
from app.detection.engine import run_rules
from app.models import Detection, Incident, LogEvent, StatusHistory
from app.services.dataset_service import get_dataset_or_404

logger = logging.getLogger("app.detection")


@dataclass
class DetectionRun:
    dataset_id: int
    events_scanned: int
    new_detections: int
    existing_detections: int
    new_incidents: int
    updated_incidents: int


def _entity(d: Detection) -> str:
    return d.src_ip or (f"user:{d.username}" if d.username else "unknown")


def _incident_key(dataset_id: int, category: str, entity: str) -> str:
    return hashlib.sha256(f"{dataset_id}|{category}|{entity}".encode()).hexdigest()


def _describe(category: str, entity: str, dets: list[Detection]) -> str:
    rules = sorted({d.rule_name for d in dets})
    who = entity.replace("user:", "user ") if entity.startswith("user:") else f"source {entity}"
    first = min(d.window_start for d in dets)
    last = max(d.window_end for d in dets)
    return (
        f"{category} activity from {who}: {len(dets)} detection(s) ({'; '.join(rules)}) between "
        f"{first:%Y-%m-%d %H:%M:%S} and {last:%Y-%m-%d %H:%M:%S} UTC, based on "
        f"{len({i for d in dets for i in d.evidence_event_ids})} log events."
    )


def run_detection(db: Session, dataset_id: int) -> DetectionRun:
    ds = get_dataset_or_404(db, dataset_id)
    events = list(db.scalars(select(LogEvent).where(LogEvent.dataset_id == dataset_id)
                             .order_by(LogEvent.timestamp, LogEvent.id)))
    findings = run_rules(events, ds.log_type)

    existing_keys = set(db.scalars(select(Detection.dedupe_key).where(Detection.dataset_id == dataset_id)))
    new_dets: list[Detection] = []
    for f in findings:
        key = f.dedupe_key(dataset_id)
        if key in existing_keys:
            continue
        existing_keys.add(key)
        d = Detection(
            dataset_id=dataset_id, rule_id=f.rule_id, rule_name=f.rule_name, category=f.category,
            severity=f.severity, base_severity=f.base_severity, src_ip=f.src_ip, username=f.username,
            window_start=f.window_start, window_end=f.window_end, event_count=f.event_count,
            threshold=f.threshold, observed=f.observed, reasoning=f.reasoning,
            severity_calculation=f.severity_calculation, evidence_event_ids=f.evidence_event_ids,
            mitre_hints=f.mitre_hints, dedupe_key=key,
        )
        db.add(d)
        new_dets.append(d)
    db.flush()

    # ---- correlation: group ALL unassigned detections of this dataset by (category, entity)
    pending = list(db.scalars(select(Detection).where(Detection.dataset_id == dataset_id, Detection.incident_id.is_(None))))
    groups: dict[tuple[str, str], list[Detection]] = {}
    for d in pending:
        groups.setdefault((d.category, _entity(d)), []).append(d)

    new_inc = upd_inc = 0
    for (category, entity), dets in groups.items():
        key = _incident_key(dataset_id, category, entity)
        inc = db.scalar(select(Incident).where(Incident.dedupe_key == key))
        if inc is None:
            inc = Incident(
                dataset_id=dataset_id, source_ip=dets[0].src_ip, category=category, severity=Severity.LOW,
                description="", status=IncidentStatus.OPEN, dedupe_key=key,
            )
            db.add(inc)
            db.flush()
            db.add(StatusHistory(incident_id=inc.id, from_status=None, to_status=IncidentStatus.OPEN))
            new_inc += 1
        else:
            upd_inc += 1
        for d in dets:
            d.incident_id = inc.id
        db.flush()
        all_dets = list(db.scalars(select(Detection).where(Detection.incident_id == inc.id)))
        inc.severity = max((d.severity for d in all_dets), key=lambda s: s.rank)
        inc.description = _describe(category, entity, all_dets)
    db.commit()
    logger.info("Detection run dataset=%s scanned=%d new_detections=%d new_incidents=%d",
                dataset_id, len(events), len(new_dets), new_inc)
    return DetectionRun(dataset_id, len(events), len(new_dets), len(findings) - len(new_dets), new_inc, upd_inc)
