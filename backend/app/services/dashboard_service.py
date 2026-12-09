from __future__ import annotations

from collections import Counter
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.enums import IncidentStatus, Severity
from app.models import Dataset, Detection, Incident, LogEvent


def summary(db: Session, dataset_id: int | None = None) -> dict:
    inc_q = select(Incident)
    det_q = select(Detection)
    if dataset_id:
        inc_q = inc_q.where(Incident.dataset_id == dataset_id)
        det_q = det_q.where(Detection.dataset_id == dataset_id)
    incidents = list(db.scalars(inc_q))
    dets = list(db.scalars(det_q))
    ev_q = select(func.count()).select_from(LogEvent)
    if dataset_id:
        ev_q = ev_q.where(LogEvent.dataset_id == dataset_id)
    sev = Counter(i.severity.value for i in incidents)
    status = Counter(i.status.value for i in incidents)
    cat = Counter(i.category for i in incidents)
    ips = Counter(d.src_ip for d in dets if d.src_ip)
    by_hour: Counter = Counter()
    for d in dets:
        by_hour[d.window_start.replace(minute=0, second=0, microsecond=0)] += 1
    timeline = [{"hour": k.isoformat(), "label": k.strftime("%m-%d %H:00"), "detections": v} for k, v in sorted(by_hour.items())]
    top_ips = []
    for ip, n in ips.most_common(8):
        worst = max((d.severity for d in dets if d.src_ip == ip), key=lambda s: s.rank)
        top_ips.append({"src_ip": ip, "detections": n, "max_severity": worst.value})
    return {
        "dataset_id": dataset_id,
        "totals": {
            "datasets": db.scalar(select(func.count()).select_from(Dataset)) or 0,
            "events": db.scalar(ev_q) or 0,
            "detections": len(dets),
            "incidents": len(incidents),
            "open_incidents": sum(1 for i in incidents if i.status in (IncidentStatus.OPEN, IncidentStatus.INVESTIGATING)),
            "critical_incidents": sev.get("Critical", 0),
        },
        "severity_distribution": [{"name": s.value, "value": sev.get(s.value, 0)} for s in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)],
        "status_distribution": [{"name": s.value, "value": status.get(s.value, 0)} for s in IncidentStatus],
        "category_distribution": [{"name": k, "value": v} for k, v in cat.most_common()],
        "detections_timeline": timeline,
        "top_source_ips": top_ips,
    }
