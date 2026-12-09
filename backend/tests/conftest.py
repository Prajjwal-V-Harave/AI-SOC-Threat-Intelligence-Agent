import tempfile

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


def make_settings(**overrides) -> Settings:
    base = dict(
        environment="test",
        database_url="sqlite://",          # in-memory
        gemini_api_key=None,
        cors_origins="http://localhost:5173",
        max_upload_mb=1,
        chroma_dir=tempfile.mkdtemp(prefix="soc_chroma_"),
        reports_dir=tempfile.mkdtemp(prefix="soc_reports_"),
        _env_file=None,                    # ignore any developer .env
    )
    base.update(overrides)
    return Settings(**base)


@pytest.fixture
def settings() -> Settings:
    return make_settings()


@pytest.fixture
def app(settings):
    return create_app(settings)


@pytest.fixture
def client(app):
    # raise_server_exceptions=False => we exercise the real 500 handler like production
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


@pytest.fixture
def db(app):
    session = app.state.session_factory()
    # TestClient lifespan not needed: create tables directly
    from app.database.session import init_db

    init_db(app.state.engine)
    try:
        yield session
    finally:
        session.close()
