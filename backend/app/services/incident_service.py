"""Incident queries, workflow (status/notes), AI analysis and chat."""
from __future__ import annotations

import logging
import math

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from app.config import Settings
from app.core.enums import AnalysisMode, IncidentStatus, Severity
from app.core.exceptions import NotFoundError
from app.llm.context import build_context, retrieval_query
from app.llm.gemini import AnalysisError, gemini_analysis, gemini_chat
from app.llm.mock import mock_analysis, mock_chat
from app.models import Detection, Incident, IncidentNote, StatusHistory
from app.rag import KnowledgeBase

logger = logging.getLogger("app.incidents")

_SEV_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3}


def get_incident_or_404(db: Session, incident_id: int) -> Incident:
    inc = db.scalar(
        select(Incident).where(Incident.id == incident_id).options(
            selectinload(Incident.detections), selectinload(Incident.notes),
            selectinload(Incident.status_history), selectinload(Incident.reports),
        )
    )
    if inc is None:
        raise NotFoundError("Incident not found.")
    return inc


def list_incidents(db: Session, *, dataset_id=None, severity=None, status=None, category=None, q=None,
                   page=1, page_size=25) -> tuple[list[tuple[Incident, int]], int]:
    stmt = select(Incident)
    if dataset_id:
        stmt = stmt.where(Incident.dataset_id == dataset_id)
    if severity:
        stmt = stmt.where(Incident.severity == severity)
    if status:
        stmt = stmt.where(Incident.status == status)
    if category:
        stmt = stmt.where(Incident.category == category)
    if q:
        like = f"%{q.strip().replace('%', '').replace('_', '')}%"
        stmt = stmt.where(or_(Incident.description.ilike(like), Incident.source_ip.ilike(like), Incident.category.ilike(like)))
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    items = list(db.scalars(stmt.order_by(Incident.created_at.desc(), Incident.id.desc())))
    items.sort(key=lambda i: (_SEV_ORDER[i.severity], -i.id))  # Critical first, then newest
    items = items[(page - 1) * page_size: page * page_size]
    counts = dict(db.execute(select(Detection.incident_id, func.count()).where(
        Detection.incident_id.in_([i.id for i in items])).group_by(Detection.incident_id)).all()) if items else {}
    return [(i, counts.get(i.id, 0)) for i in items], total


def pages_for(total: int, size: int) -> int:
    return max(1, math.ceil(total / size))


def change_status(db: Session, incident_id: int, new: IncidentStatus) -> Incident:
    inc = get_incident_or_404(db, incident_id)
    if inc.status != new:
        db.add(StatusHistory(incident_id=inc.id, from_status=inc.status, to_status=new))
        inc.status = new
        db.commit()
        db.refresh(inc)
    return get_incident_or_404(db, incident_id)


def add_note(db: Session, incident_id: int, note: str, author: str) -> IncidentNote:
    inc = get_incident_or_404(db, incident_id)
    n = IncidentNote(incident_id=inc.id, note=note.strip(), author=author.strip() or "analyst")
    db.add(n)
    db.commit()
    return n


def analyze_incident(db: Session, settings: Settings, kb: KnowledgeBase, incident_id: int, llm_model=None) -> tuple[Incident, str | None]:
    """Retrieve threat intel, then explain. Falls back to labelled MOCK mode if Gemini is unavailable."""
    inc = get_incident_or_404(db, incident_id)
    ctx = build_context(db, inc)
    sources = kb.search(retrieval_query(ctx), settings.rag_top_k)
    mode, note = AnalysisMode.MOCK, None
    analysis = None
    if settings.analysis_mode == "gemini":
        try:
            analysis = gemini_analysis(settings, ctx, sources, model=llm_model)
            mode = AnalysisMode.GEMINI
        except AnalysisError as exc:
            note = f"Gemini analysis failed ({exc}); showing offline MOCK analysis instead."
    if analysis is None:
        analysis = mock_analysis(ctx, sources)
    inc.analysis = analysis.model_dump()
    inc.analysis_mode = mode
    inc.retrieved_sources = sources
    inc.recommended_response = "\n".join(f"{i}. {a}" for i, a in enumerate(analysis.recommended_actions, 1))
    db.commit()
    return get_incident_or_404(db, incident_id), note


def analyze_all(db: Session, settings: Settings, kb: KnowledgeBase, dataset_id: int | None = None, llm_model=None) -> int:
    stmt = select(Incident.id).where(Incident.analysis.is_(None))
    if dataset_id:
        stmt = stmt.where(Incident.dataset_id == dataset_id)
    ids = list(db.scalars(stmt))
    for i in ids:
        analyze_incident(db, settings, kb, i, llm_model=llm_model)
    return len(ids)


def chat(db: Session, settings: Settings, kb: KnowledgeBase, incident_id: int, question: str, history: list[dict],
         llm_model=None) -> tuple[str, AnalysisMode, str | None]:
    inc = get_incident_or_404(db, incident_id)
    ctx = build_context(db, inc)
    sources = inc.retrieved_sources or kb.search(retrieval_query(ctx), settings.rag_top_k)
    if settings.analysis_mode == "gemini":
        try:
            return gemini_chat(settings, question, history, ctx, inc.analysis, sources, model=llm_model), AnalysisMode.GEMINI, None
        except AnalysisError as exc:
            return mock_chat(question, ctx, inc.analysis), AnalysisMode.MOCK, f"Gemini unavailable ({exc}); offline MOCK answer."
    return mock_chat(question, ctx, inc.analysis), AnalysisMode.MOCK, None
