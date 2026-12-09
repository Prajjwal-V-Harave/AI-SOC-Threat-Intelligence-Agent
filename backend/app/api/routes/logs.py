import logging
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, File, Form, Path, Query, Response, UploadFile
from sqlalchemy.orm import Session

from app.api.deps import get_db, get_settings_dep
from app.config import Settings
from app.core.enums import Outcome
from app.schemas.logs import DatasetOut, DemoResponse, EventPage, LogEventOut, RejectionSample, UploadResponse
from app.services import dataset_service as ds_svc
from app.services.ingestion_service import IngestResult, ingest_file, load_demo_datasets

router = APIRouter(prefix="/logs", tags=["logs"])
logger = logging.getLogger("app.api.logs")

LogTypeParam = Literal["auto", "auth", "firewall", "network", "system"]
DatasetId = Path(ge=1, le=2**31 - 1)


def _to_response(db: Session, r: IngestResult) -> UploadResponse:
    return UploadResponse(
        dataset=ds_svc.dataset_out(db, r.dataset),
        created=r.created,
        accepted_rows=r.accepted_rows,
        rejected_rows=r.rejected_rows,
        rejection_samples=[RejectionSample(row=s.row_number, reason=s.reason) for s in r.rejection_samples],
        message=r.message,
    )


@router.post("/upload", response_model=UploadResponse)
def upload_log(
    response: Response,
    file: UploadFile = File(...),
    log_type: LogTypeParam = Form("auto"),
    name: str | None = Form(None, max_length=200),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
):
    """Upload a CSV/JSON log file. 201 = new dataset, 200 = identical file already imported."""
    data = file.file.read(settings.max_upload_bytes + 1)  # never read more than limit + 1 byte
    result = ingest_file(
        db, settings, filename=file.filename, content_type=file.content_type,
        data=data, log_type_hint=log_type, name=name,
    )
    response.status_code = 201 if result.created else 200
    return _to_response(db, result)


@router.post("/demo", response_model=DemoResponse)
def load_demo(db: Session = Depends(get_db), settings: Settings = Depends(get_settings_dep)):
    """Load the bundled sample datasets. Safe to call repeatedly: nothing is duplicated."""
    results = load_demo_datasets(db, settings)
    return DemoResponse(
        datasets=[_to_response(db, r) for r in results],
        created_count=sum(1 for r in results if r.created),
        existing_count=sum(1 for r in results if not r.created),
    )


@router.get("/datasets", response_model=list[DatasetOut])
def list_datasets(db: Session = Depends(get_db)):
    return ds_svc.list_datasets(db)


@router.get("/datasets/{dataset_id}", response_model=DatasetOut)
def get_dataset(dataset_id: int = DatasetId, db: Session = Depends(get_db)):
    return ds_svc.dataset_out(db, ds_svc.get_dataset_or_404(db, dataset_id))


@router.delete("/datasets/{dataset_id}", status_code=204)
def delete_dataset(dataset_id: int = DatasetId, db: Session = Depends(get_db)):
    ds_svc.delete_dataset(db, dataset_id)
    return Response(status_code=204)


@router.get("/datasets/{dataset_id}/events", response_model=EventPage)
def list_events(
    dataset_id: int = DatasetId,
    q: str | None = Query(None, max_length=100, description="Substring search across text fields"),
    outcome: Outcome | None = None,
    src_ip: str | None = Query(None, max_length=45),
    username: str | None = Query(None, max_length=128),
    event_type: str | None = Query(None, max_length=64),
    start: datetime | None = None,
    end: datetime | None = None,
    order: Literal["asc", "desc"] = "asc",
    page: int = Query(1, ge=1, le=1_000_000),
    page_size: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    items, total = ds_svc.query_events(
        db, dataset_id, q=q, outcome=outcome, src_ip=src_ip, username=username,
        event_type=event_type, start=start, end=end, order=order, page=page, page_size=page_size,
    )
    return EventPage(
        items=[LogEventOut.model_validate(i) for i in items],
        total=total, page=page, page_size=page_size, pages=ds_svc.pages_for(total, page_size),
    )


@router.get("/datasets/{dataset_id}/events/{event_id}", response_model=LogEventOut)
def get_event(dataset_id: int = DatasetId, event_id: int = Path(ge=1), db: Session = Depends(get_db)):
    """Fetch one event, e.g. to inspect evidence cited by a detection."""
    return ds_svc.get_event_or_404(db, dataset_id, event_id)
