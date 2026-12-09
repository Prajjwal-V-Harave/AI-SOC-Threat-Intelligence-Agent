"""Application factory."""
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import dashboard, detections, incidents, logs, system
from app.config import Settings, get_settings
from app.core.exceptions import register_exception_handlers
from app.core.middleware import RequestContextMiddleware
from app.database.session import create_db_engine, create_session_factory, init_db
from app.logging_config import setup_logging

logger = logging.getLogger("app.main")


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    setup_logging(settings.log_level)

    engine = create_db_engine(settings.database_url)
    session_factory = create_session_factory(engine)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        init_db(engine)
        logger.info(
            "Started %s v%s env=%s analysis_mode=%s",
            settings.app_name, settings.app_version, settings.environment, settings.analysis_mode,
        )
        if settings.analysis_mode == "mock":
            logger.warning("Gemini not active: AI analysis will run in labelled MOCK mode.")
        yield
        engine.dispose()

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        lifespan=lifespan,
        docs_url="/docs" if settings.docs_enabled else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.docs_enabled else None,
    )
    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.kb = None
    app.state.llm_model = None

    register_exception_handlers(app)

    # Middleware order: last added = outermost. CORS must wrap everything so that
    # error responses (413 etc.) still carry CORS headers for the browser.
    app.add_middleware(RequestContextMiddleware, max_body_bytes=settings.max_request_bytes)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,   # exact origins only, never "*"
        allow_credentials=False,                    # no cookies/sessions are used
        allow_methods=["GET", "POST", "PATCH", "DELETE"],
        allow_headers=["Content-Type", "Authorization"],
        expose_headers=["X-Request-ID", "Content-Disposition"],
        max_age=600,
    )

    app.include_router(system.router, prefix="/api/v1")
    app.include_router(logs.router, prefix="/api/v1")
    app.include_router(detections.router, prefix="/api/v1")
    app.include_router(incidents.router, prefix="/api/v1")
    app.include_router(dashboard.router, prefix="/api/v1")
    return app


app = create_app()
