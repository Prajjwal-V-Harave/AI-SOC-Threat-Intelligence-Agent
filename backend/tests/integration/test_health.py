def test_health_ok_in_mock_mode(client):
    r = client.get("/api/v1/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["database"] == "ok"
    assert body["analysis_mode"] == "mock"
    assert body["gemini_configured"] is False
    assert body["environment"] == "test"


def test_health_reports_gemini_mode_without_leaking_key(tmp_path):
    from fastapi.testclient import TestClient

    from app.main import create_app
    from tests.conftest import make_settings

    app = create_app(make_settings(gemini_api_key="sk-very-secret"))
    with TestClient(app) as c:
        r = c.get("/api/v1/health")
    assert r.json()["analysis_mode"] == "gemini"
    assert "sk-very-secret" not in r.text
