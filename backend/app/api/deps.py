"""FastAPI dependencies. Settings/engine/session factory live on app.state (see main.py)."""
from collections.abc import Iterator

from fastapi import Request
from sqlalchemy.orm import Session

from app.config import Settings


def get_settings_dep(request: Request) -> Settings:
    return request.app.state.settings


def get_db(request: Request) -> Iterator[Session]:
    session: Session = request.app.state.session_factory()
    try:
        yield session
    finally:
        session.close()  # uncommitted work is rolled back


def get_kb(request: Request):
    """Lazily build the knowledge base so startup stays fast and tests that never use RAG pay nothing."""
    state = request.app.state
    if getattr(state, "kb", None) is None:
        from app.rag import KnowledgeBase

        kb = KnowledgeBase(state.settings)
        kb.ensure_indexed()
        state.kb = kb
    return state.kb


def get_llm_model(request: Request):
    """Test hook: tests may set app.state.llm_model to a fake chat model."""
    return getattr(request.app.state, "llm_model", None)
