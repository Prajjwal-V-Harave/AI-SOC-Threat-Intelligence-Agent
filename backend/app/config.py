"""Application settings, loaded from environment variables / backend/.env.

Secrets (GEMINI_API_KEY) are held as SecretStr so they never appear in logs or repr().
"""
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parents[1]  # .../backend
DATA_DIR = BASE_DIR / "data"
SAMPLE_LOGS_DIR = DATA_DIR / "sample_logs"
KNOWLEDGE_BASE_DIR = DATA_DIR / "knowledge_base"
DEFAULT_CHROMA_DIR = DATA_DIR / "chroma"
DEFAULT_REPORTS_DIR = DATA_DIR / "reports"
DEFAULT_DATABASE_URL = f"sqlite:///{(DATA_DIR / 'soc_agent.db').as_posix()}"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=BASE_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "AI-Powered SOC Threat Intelligence Agent"
    app_version: str = "1.0.0"
    environment: Literal["development", "production", "test"] = "development"
    log_level: str = "INFO"

    database_url: str = DEFAULT_DATABASE_URL

    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    max_upload_mb: int = 10
    max_rows: int = 50_000

    gemini_api_key: SecretStr | None = None
    gemini_model: str = "gemini-2.5-flash"
    gemini_embedding_model: str = "gemini-embedding-001"
    force_mock_analysis: bool = False
    llm_timeout_seconds: int = 45

    knowledge_base_dir: Path = KNOWLEDGE_BASE_DIR
    chroma_dir: Path = DEFAULT_CHROMA_DIR
    reports_dir: Path = DEFAULT_REPORTS_DIR
    rag_top_k: int = 4

    # ---- validators -------------------------------------------------
    @field_validator("gemini_api_key", mode="before")
    @classmethod
    def _blank_key_is_unset(cls, v):
        # An empty value in .env (e.g. `GEMINI_API_KEY=`) means "not set".
        if isinstance(v, str) and not v.strip():
            return None
        return v

    @field_validator("database_url", mode="before")
    @classmethod
    def _blank_db_uses_default(cls, v):
        if v is None or (isinstance(v, str) and not v.strip()):
            return DEFAULT_DATABASE_URL
        return v

    @field_validator("log_level")
    @classmethod
    def _log_level(cls, v: str) -> str:
        v = v.upper()
        if v not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ValueError("LOG_LEVEL must be DEBUG, INFO, WARNING, ERROR or CRITICAL")
        return v

    @field_validator("cors_origins")
    @classmethod
    def _cors(cls, v: str) -> str:
        origins = [o.strip() for o in v.split(",") if o.strip()]
        if not origins:
            raise ValueError("CORS_ORIGINS must contain at least one origin")
        for o in origins:
            if o == "*" or "*" in o:
                raise ValueError("Wildcard CORS origins are not allowed; list exact origins")
            if not o.startswith(("http://", "https://")):
                raise ValueError(f"Invalid CORS origin (needs http:// or https://): {o}")
        return ",".join(origins)

    @field_validator("max_upload_mb")
    @classmethod
    def _upload(cls, v: int) -> int:
        if not 1 <= v <= 100:
            raise ValueError("MAX_UPLOAD_MB must be between 1 and 100")
        return v

    @field_validator("max_rows")
    @classmethod
    def _rows(cls, v: int) -> int:
        if not 1 <= v <= 500_000:
            raise ValueError("MAX_ROWS must be between 1 and 500000")
        return v

    # ---- derived ----------------------------------------------------
    @property
    def cors_origin_list(self) -> list[str]:
        return self.cors_origins.split(",")

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024

    @property
    def max_request_bytes(self) -> int:
        # Upload limit plus 1 MiB headroom for multipart framing/form fields.
        return self.max_upload_bytes + 1024 * 1024

    @property
    def sample_logs_dir(self) -> Path:
        return SAMPLE_LOGS_DIR

    @property
    def gemini_configured(self) -> bool:
        return self.gemini_api_key is not None and bool(self.gemini_api_key.get_secret_value())

    @property
    def analysis_mode(self) -> Literal["gemini", "mock"]:
        if self.gemini_configured and not self.force_mock_analysis:
            return "gemini"
        return "mock"

    @property
    def docs_enabled(self) -> bool:
        return self.environment != "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()
