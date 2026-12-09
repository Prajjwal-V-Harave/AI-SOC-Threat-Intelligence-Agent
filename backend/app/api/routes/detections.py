from dataclasses import asdict

from fastapi import APIRouter, Depends, Path, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.core.enums import Severity
from app.core.exceptions import NotFoundError
from app.detection.engine import rule_catalog
from app.models import Detection
from app.schemas.incidents import DetectionOut, DetectionPage, DetectionRunOut
from app.services import detection_service as svc
from app.services.dataset_service import get_dataset_or_404, pages_for

router = APIRouter(prefix="/detections", tags=["detections"])


@router.get("/rules")
def list_rules():
    """The deterministic rule catalogue (what the engine can detect)."""
    return rule_catalog()


@router.post("/run/{dataset_id}", response_model=DetectionRunOut)
def run(dataset_id: int = Path(ge=1, le=2**31 - 1), db: Session = Depends(get_db)):
    """Run all applicable rules on a dataset and correlate detections into incidents. Idempotent."""
    return DetectionRunOut(**asdict(svc.run_detection(db, dataset_id)))


@router.get("", response_model=DetectionPage)
def list_detections(
    dataset_id: int | None = Query(None, ge=1),
    severity: Severity | None = None,
    rule_id: str | None = Query(None, max_length=64),
    src_ip: str | None = Query(None, max_length=45),
    incident_id: int | None = Query(None, ge=1),
    page: int = Query(1, ge=1, le=100_000),
    page_size: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    if dataset_id:
        get_dataset_or_404(db, dataset_id)
    stmt = select(Detection)
    for col, val in ((Detection.dataset_id, dataset_id), (Detection.severity, severity), (Detection.rule_id, rule_id),
                     (Detection.src_ip, src_ip), (Detection.incident_id, incident_id)):
        if val is not None:
            stmt = stmt.where(col == val)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    items = list(db.scalars(stmt.order_by(Detection.window_start, Detection.id).limit(page_size).offset((page - 1) * page_size)))
    return DetectionPage(items=items, total=total, page=page, page_size=page_size, pages=pages_for(total, page_size))


@router.get("/{detection_id}", response_model=DetectionOut)
def get_detection(detection_id: int = Path(ge=1, le=2**31 - 1), db: Session = Depends(get_db)):
    d = db.get(Detection, detection_id)
    if d is None:
        raise NotFoundError("Detection not found.")
    return d
