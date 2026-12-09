from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from app.core.enums import IncidentStatus, LogType, Outcome, Severity
from app.models import Dataset, Detection, Incident, IncidentNote, LogEvent, StatusHistory

T0 = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def make_dataset(db, h="h1"):
    ds = Dataset(name="auth", log_type=LogType.AUTH, source_filename="auth.csv", content_hash=h)
    db.add(ds)
    db.flush()
    return ds


def make_event(ds, i=1):
    return LogEvent(
        dataset_id=ds.id, row_number=i, timestamp=T0 + timedelta(seconds=i),
        log_type=LogType.AUTH, src_ip="203.0.113.5", username="admin",
        outcome=Outcome.FAILURE, raw={"k": "v"},
    )


def make_detection(ds, key="d1", event_ids=None):
    return Detection(
        dataset_id=ds.id, rule_id="brute_force", rule_name="Brute force", category="brute_force",
        severity=Severity.CRITICAL, base_severity=Severity.HIGH, src_ip="203.0.113.5",
        window_start=T0, window_end=T0 + timedelta(minutes=1), event_count=12,
        threshold={"failures": 10, "window_seconds": 300}, observed={"failures": 12},
        reasoning="12 failures in 60s from one IP", evidence_event_ids=event_ids or [1, 2],
        severity_calculation=[
            {"step": "base", "severity": "High", "reason": ">=10 failures"},
            {"step": "escalation", "severity": "Critical", "reason": "followed by success"},
        ],
        mitre_hints=["T1110.001"], dedupe_key=key,
    )


def test_tables_created(db):
    names = {r[0] for r in db.execute(text("SELECT name FROM sqlite_master WHERE type='table'"))}
    assert {"datasets", "log_events", "detections", "incidents", "incident_notes",
            "status_history", "reports"} <= names


def test_event_roundtrip_is_timezone_aware(db):
    ds = make_dataset(db)
    db.add(make_event(ds))
    db.commit()
    ev = db.scalar(select(LogEvent))
    assert ev.timestamp.tzinfo is not None
    assert ev.timestamp == T0 + timedelta(seconds=1)
    assert ev.outcome is Outcome.FAILURE and ev.raw == {"k": "v"}


def test_naive_datetime_rejected(db):
    ds = make_dataset(db)
    ev = make_event(ds)
    ev.timestamp = datetime(2026, 1, 1)
    db.add(ev)
    with pytest.raises(Exception):
        db.flush()


def test_detection_keeps_full_explanation(db):
    ds = make_dataset(db)
    db.add(make_detection(ds, event_ids=[5, 6, 7]))
    db.commit()
    d = db.scalar(select(Detection))
    assert d.evidence_event_ids == [5, 6, 7]
    assert d.threshold["failures"] == 10 and d.observed["failures"] == 12
    assert d.severity_calculation[-1]["severity"] == "Critical"
    assert d.severity is Severity.CRITICAL and d.base_severity is Severity.HIGH


def test_detection_dedupe_key_unique(db):
    ds = make_dataset(db)
    db.add(make_detection(ds, "same"))
    db.commit()
    db.add(make_detection(ds, "same"))
    with pytest.raises(IntegrityError):
        db.commit()


def test_dataset_content_hash_unique(db):
    make_dataset(db, "dup")
    db.commit()
    db.add(Dataset(name="x", log_type=LogType.AUTH, source_filename="x.csv", content_hash="dup"))
    with pytest.raises(IntegrityError):
        db.commit()


def test_incident_defaults_public_id_and_unique_dedupe(db):
    ds = make_dataset(db)
    inc = Incident(dataset_id=ds.id, source_ip="203.0.113.5", category="brute_force",
                   severity=Severity.HIGH, description="d", dedupe_key="k1")
    db.add(inc)
    db.commit()
    assert inc.status is IncidentStatus.OPEN
    assert inc.public_id == f"INC-{inc.id:04d}" and inc.public_id.startswith("INC-")
    assert inc.analysis is None and inc.analysis_mode is None
    db.add(Incident(dataset_id=ds.id, category="x", severity=Severity.LOW, description="d", dedupe_key="k1"))
    with pytest.raises(IntegrityError):
        db.commit()


def test_incident_links_detections_notes_history(db):
    ds = make_dataset(db)
    inc = Incident(dataset_id=ds.id, category="brute_force", severity=Severity.HIGH,
                   description="d", dedupe_key="k2")
    det = make_detection(ds)
    inc.detections.append(det)
    inc.notes.append(IncidentNote(note="checked firewall"))
    inc.status_history.append(StatusHistory(from_status=None, to_status=IncidentStatus.OPEN))
    db.add(inc)
    db.commit()
    db.refresh(inc)
    assert inc.detections[0].rule_id == "brute_force"
    assert inc.notes[0].author == "analyst"
    assert inc.status_history[0].to_status is IncidentStatus.OPEN


def test_deleting_dataset_cascades(db):
    ds = make_dataset(db)
    db.add(make_event(ds))
    inc = Incident(dataset_id=ds.id, category="c", severity=Severity.LOW, description="d", dedupe_key="k3")
    inc.detections.append(make_detection(ds, "dk"))
    inc.notes.append(IncidentNote(note="n"))
    db.add(inc)
    db.commit()
    db.delete(ds)
    db.commit()
    for model in (LogEvent, Detection, Incident, IncidentNote):
        assert db.scalar(select(model)) is None


def test_foreign_keys_enforced(db):
    db.add(LogEvent(dataset_id=9999, row_number=1, timestamp=T0, log_type=LogType.AUTH))
    with pytest.raises(IntegrityError):
        db.commit()
