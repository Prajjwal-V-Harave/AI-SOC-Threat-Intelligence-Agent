import logging

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.api.deps import get_db, get_settings_dep
from app.config import Settings
from app.schemas.common import HealthResponse

router = APIRouter(tags=["system"])
logger = logging.getLogger("app.health")


@router.get("/health", response_model=HealthResponse)
def health(db: Session = Depends(get_db), settings: Settings = Depends(get_settings_dep)):
    """Liveness + configuration summary. Never reveals secrets or internal paths."""
    try:
        db.execute(text("SELECT 1"))
        db_status = "ok"
    except Exception:
        logger.exception("Database health check failed")
        db_status = "error"
    return HealthResponse(
        status="ok" if db_status == "ok" else "degraded",
        app=settings.app_name,
        version=settings.app_version,
        environment=settings.environment,
        database=db_status,
        analysis_mode=settings.analysis_mode,
        gemini_configured=settings.gemini_configured,
    )
