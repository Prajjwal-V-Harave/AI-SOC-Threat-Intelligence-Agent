import pytest
from pydantic import ValidationError

from tests.conftest import make_settings


def test_defaults_use_mock_mode_without_key():
    s = make_settings()
    assert s.analysis_mode == "mock"
    assert s.gemini_configured is False


def test_key_enables_gemini_mode():
    s = make_settings(gemini_api_key="abc123")
    assert s.analysis_mode == "gemini"
    assert s.gemini_configured is True


def test_force_mock_overrides_key():
    s = make_settings(gemini_api_key="abc123", force_mock_analysis=True)
    assert s.analysis_mode == "mock"


def test_blank_key_treated_as_unset():
    s = make_settings(gemini_api_key="   ")
    assert s.gemini_api_key is None


def test_secret_not_leaked_in_repr():
    s = make_settings(gemini_api_key="super-secret-value")
    assert "super-secret-value" not in repr(s)
    assert "super-secret-value" not in str(s.model_dump())


@pytest.mark.parametrize("bad", ["*", "http://*.example.com", "localhost:5173", ""])
def test_invalid_cors_rejected(bad):
    with pytest.raises(ValidationError):
        make_settings(cors_origins=bad)


def test_cors_list_parsed_and_trimmed():
    s = make_settings(cors_origins=" http://a.com , https://b.com ")
    assert s.cors_origin_list == ["http://a.com", "https://b.com"]


@pytest.mark.parametrize("bad", [0, 101, -5])
def test_upload_limit_bounds(bad):
    with pytest.raises(ValidationError):
        make_settings(max_upload_mb=bad)


def test_upload_bytes_conversion():
    s = make_settings(max_upload_mb=2)
    assert s.max_upload_bytes == 2 * 1024 * 1024
    assert s.max_request_bytes > s.max_upload_bytes


def test_docs_disabled_in_production():
    assert make_settings(environment="production").docs_enabled is False
    assert make_settings(environment="development").docs_enabled is True


def test_bad_log_level_rejected():
    with pytest.raises(ValidationError):
        make_settings(log_level="LOUD")


def test_blank_env_values_load_from_dotenv_file(tmp_path):
    """Regression: the shipped .env.example has blank DATABASE_URL/GEMINI_API_KEY."""
    from app.config import DEFAULT_DATABASE_URL, Settings

    env = tmp_path / ".env"
    env.write_text("DATABASE_URL=\nGEMINI_API_KEY=\nCORS_ORIGINS=http://localhost:5173\n")
    s = Settings(_env_file=env)
    assert s.database_url == DEFAULT_DATABASE_URL
    assert s.gemini_api_key is None


def test_shipped_env_example_is_valid():
    from pathlib import Path

    from app.config import BASE_DIR, Settings

    s = Settings(_env_file=Path(BASE_DIR) / ".env.example")
    assert s.analysis_mode == "mock" and s.max_upload_mb == 10
