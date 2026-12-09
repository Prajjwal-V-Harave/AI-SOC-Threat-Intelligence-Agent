from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_db, get_kb, get_llm_model, get_settings_dep
from app.config import Settings
from app.models import Dataset
from app.services import dashboard_service, detection_service, incident_service
from app.services.ingestion_service import load_demo_datasets

router = APIRouter(tags=["dashboard"])


@router.get("/dashboard/summary")
def dashboard_summary(dataset_id: int | None = Query(None, ge=1), db: Session = Depends(get_db)):
    return dashboard_service.summary(db, dataset_id)


@router.post("/demo/run")
def run_demo_pipeline(
    db: Session = Depends(get_db), settings: Settings = Depends(get_settings_dep),
    kb=Depends(get_kb), llm=Depends(get_llm_model),
):
    """One click: load demo logs -> detect -> correlate -> analyse. Safe to repeat."""
    results = load_demo_datasets(db, settings)
    runs = [detection_service.run_detection(db, r.dataset.id) for r in results]
    analysed = incident_service.analyze_all(db, settings, kb, llm_model=llm)
    return {
        "datasets": len(results),
        "events_scanned": sum(r.events_scanned for r in runs),
        "new_detections": sum(r.new_detections for r in runs),
        "new_incidents": sum(r.new_incidents for r in runs),
        "incidents_analysed": analysed,
        "analysis_mode": settings.analysis_mode,
    }


@router.get("/knowledge/stats")
def knowledge_stats(kb=Depends(get_kb)):
    return kb.stats()


@router.get("/knowledge/search")
def knowledge_search(q: str = Query(..., min_length=2, max_length=200), k: int = Query(4, ge=1, le=10), kb=Depends(get_kb)):
    return kb.search(q, k)
