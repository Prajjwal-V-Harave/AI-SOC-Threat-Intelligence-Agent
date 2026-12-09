from typing import Literal

from fastapi import APIRouter, Depends, Path, Query
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.api.deps import get_db, get_kb, get_llm_model, get_settings_dep
from app.config import Settings
from app.core.enums import IncidentStatus, Severity
from app.schemas.incidents import (
    ChatRequest, ChatResponse, IncidentDetail, IncidentPage, IncidentSummary, NoteCreate, NoteOut,
    ReportOut, StatusUpdate,
)
from app.services import incident_service as svc
from app.services import report_service

router = APIRouter(prefix="/incidents", tags=["incidents"])
IncId = Path(ge=1, le=2**31 - 1)


def _summary(inc, n: int) -> IncidentSummary:
    out = IncidentSummary.model_validate(inc)
    out.detection_count = n
    return out


def _detail(inc) -> IncidentDetail:
    out = IncidentDetail.model_validate(inc)
    out.detection_count = len(inc.detections)
    return out


@router.get("", response_model=IncidentPage)
def list_incidents(
    dataset_id: int | None = Query(None, ge=1),
    severity: Severity | None = None,
    status: IncidentStatus | None = None,
    category: str | None = Query(None, max_length=64),
    q: str | None = Query(None, max_length=100),
    page: int = Query(1, ge=1, le=100_000),
    page_size: int = Query(25, ge=1, le=100),
    db: Session = Depends(get_db),
):
    rows, total = svc.list_incidents(db, dataset_id=dataset_id, severity=severity, status=status,
                                     category=category, q=q, page=page, page_size=page_size)
    return IncidentPage(items=[_summary(i, n) for i, n in rows], total=total, page=page, page_size=page_size,
                        pages=svc.pages_for(total, page_size))


@router.get("/{incident_id}", response_model=IncidentDetail)
def get_incident(incident_id: int = IncId, db: Session = Depends(get_db)):
    return _detail(svc.get_incident_or_404(db, incident_id))


@router.patch("/{incident_id}/status", response_model=IncidentDetail)
def update_status(body: StatusUpdate, incident_id: int = IncId, db: Session = Depends(get_db)):
    return _detail(svc.change_status(db, incident_id, body.status))


@router.post("/{incident_id}/notes", response_model=NoteOut, status_code=201)
def create_note(body: NoteCreate, incident_id: int = IncId, db: Session = Depends(get_db)):
    return svc.add_note(db, incident_id, body.note, body.author)


@router.post("/{incident_id}/analyze", response_model=IncidentDetail)
def analyze(
    incident_id: int = IncId, db: Session = Depends(get_db), settings: Settings = Depends(get_settings_dep),
    kb=Depends(get_kb), llm=Depends(get_llm_model),
):
    """Retrieve threat intelligence and generate the explanation (Gemini, or labelled MOCK mode)."""
    inc, _note = svc.analyze_incident(db, settings, kb, incident_id, llm_model=llm)
    return _detail(inc)


@router.post("/{incident_id}/chat", response_model=ChatResponse)
def chat(
    body: ChatRequest, incident_id: int = IncId, db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep), kb=Depends(get_kb), llm=Depends(get_llm_model),
):
    answer, mode, note = svc.chat(db, settings, kb, incident_id, body.question,
                                  [m.model_dump() for m in body.history], llm_model=llm)
    return ChatResponse(answer=answer, mode=mode, note=note)


@router.post("/{incident_id}/reports", response_model=ReportOut, status_code=201)
def create_report(
    format: Literal["md", "pdf"] = Query("md"), incident_id: int = IncId,
    db: Session = Depends(get_db), settings: Settings = Depends(get_settings_dep),
):
    return report_service.generate(db, settings, incident_id, format)


@router.get("/{incident_id}/reports/{report_id}/download")
def download_report(
    incident_id: int = IncId, report_id: int = Path(ge=1, le=2**31 - 1),
    db: Session = Depends(get_db), settings: Settings = Depends(get_settings_dep),
):
    path, rep = report_service.resolve_file(db, settings, incident_id, report_id)
    media = "application/pdf" if rep.format == "pdf" else "text/markdown; charset=utf-8"
    return FileResponse(path, media_type=media, filename=path.name)
