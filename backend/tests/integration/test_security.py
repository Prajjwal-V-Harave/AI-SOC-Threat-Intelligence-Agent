import pytest
from fastapi import Request
from fastapi.testclient import TestClient

from app.main import create_app
from tests.conftest import make_settings

ORIGIN = "http://localhost:5173"


@pytest.fixture
def echo_client():
    """App with a test-only POST route that reads the whole body."""
    app = create_app(make_settings(max_upload_mb=1))

    @app.post("/_test/echo")
    async def echo(request: Request):
        body = await request.body()
        return {"size": len(body)}

    @app.get("/_test/boom")
    def boom():
        raise RuntimeError("secret internal detail /etc/passwd")

    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


# ---- CORS -------------------------------------------------------------
def test_cors_allows_configured_origin(client):
    r = client.get("/api/v1/health", headers={"Origin": ORIGIN})
    assert r.headers["access-control-allow-origin"] == ORIGIN
    assert "access-control-allow-credentials" not in r.headers


def test_cors_blocks_other_origin(client):
    r = client.get("/api/v1/health", headers={"Origin": "http://evil.example"})
    assert "access-control-allow-origin" not in r.headers


def test_cors_preflight(client):
    r = client.options(
        "/api/v1/health",
        headers={
            "Origin": ORIGIN,
            "Access-Control-Request-Method": "PATCH",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert r.status_code == 200
    assert r.headers["access-control-allow-origin"] == ORIGIN
    assert "PATCH" in r.headers["access-control-allow-methods"]


def test_cors_preflight_rejects_disallowed_method(client):
    r = client.options(
        "/api/v1/health",
        headers={"Origin": ORIGIN, "Access-Control-Request-Method": "PUT"},
    )
    assert r.status_code == 400


# ---- headers / request id ------------------------------------------------
def test_security_headers_and_request_id(client):
    r = client.get("/api/v1/health")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["cache-control"] == "no-store"
    assert len(r.headers["x-request-id"]) == 12


# ---- body size limits -------------------------------------------------------
def test_small_body_accepted(echo_client):
    r = echo_client.post("/_test/echo", content=b"x" * 1000)
    assert r.status_code == 200 and r.json()["size"] == 1000


def test_oversized_content_length_rejected(echo_client):
    r = echo_client.post("/_test/echo", content=b"x" * (3 * 1024 * 1024))
    assert r.status_code == 413
    assert r.json()["error"]["code"] == "payload_too_large"


def test_oversized_chunked_body_rejected(echo_client):
    def gen():
        for _ in range(30):
            yield b"x" * (100 * 1024)  # 3 MB total, no Content-Length header

    r = echo_client.post("/_test/echo", content=gen())
    assert r.status_code == 413
    assert r.json()["error"]["code"] == "payload_too_large"


# ---- safe errors -------------------------------------------------------------
def test_unhandled_error_is_sanitised(echo_client):
    r = echo_client.get("/_test/boom")
    assert r.status_code == 500
    assert r.json()["error"]["code"] == "internal_error"
    assert "passwd" not in r.text and "RuntimeError" not in r.text


def test_404_uniform_format(client):
    r = client.get("/api/v1/nope")
    assert r.status_code == 404
    err = r.json()["error"]
    assert err["code"] == "http_404" and err["request_id"]


def test_405_uniform_format(client):
    r = client.post("/api/v1/health")
    assert r.status_code == 405
    assert r.json()["error"]["code"] == "http_405"


def test_validation_error_does_not_echo_input():
    app = create_app(make_settings())
    from pydantic import BaseModel

    class Body(BaseModel):
        n: int

    @app.post("/_test/val")
    def val(b: Body):
        return b

    with TestClient(app) as c:
        r = c.post("/_test/val", json={"n": "SENSITIVE-VALUE"})
    assert r.status_code == 422
    assert "SENSITIVE-VALUE" not in r.text
    assert r.json()["error"]["details"][0]["loc"] == ["body", "n"]


def test_docs_hidden_in_production():
    app = create_app(make_settings(environment="production"))
    with TestClient(app) as c:
        assert c.get("/docs").status_code == 404
        assert c.get("/openapi.json").status_code == 404
