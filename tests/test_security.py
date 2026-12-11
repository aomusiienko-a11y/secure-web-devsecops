import secrets
import pytest
from app import app


@pytest.fixture
def client():
    app.config["TESTING"] = True

    with app.test_client() as client:
        yield client


def test_home(client):
    response = client.get("/")
    assert response.status_code == 200


def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json["status"] == "healthy"


def test_valid_input(client):
    response = client.get("/api/search?q=Security")
    assert response.status_code == 200


def test_invalid_input(client):
    response = client.get(
        "/api/search",
        query_string={"q": "<script>alert(1)</script>"}
    )

    assert response.status_code == 400


def test_empty_input(client):
    response = client.get("/api/search?q=")
    assert response.status_code == 400


def test_long_input(client):
    response = client.get(
        "/api/search",
        query_string={"q": "A" * 101}
    )

    assert response.status_code == 400


def test_missing_token(client, monkeypatch):
    monkeypatch.setenv("API_TOKEN", secrets.token_hex(32))

    response = client.get("/api/protected")
    assert response.status_code == 401


def test_invalid_token(client, monkeypatch):
    monkeypatch.setenv("API_TOKEN", secrets.token_hex(32))

    response = client.get(
        "/api/protected",
        headers={"Authorization": "Bearer invalid"}
    )

    assert response.status_code == 401


def test_valid_token(client, monkeypatch):
    token = secrets.token_hex(32)
    monkeypatch.setenv("API_TOKEN", token)

    response = client.get(
        "/api/protected",
        headers={"Authorization": "Bearer " + token}
    )

    assert response.status_code == 200
    assert response.json["status"] == "authorized"


def test_missing_configuration(client, monkeypatch):
    monkeypatch.delenv("API_TOKEN", raising=False)

    response = client.get("/api/protected")
    assert response.status_code == 503


def test_security_headers(client):
    response = client.get("/")

    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert "Content-Security-Policy" in response.headers
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["Referrer-Policy"] == "no-referrer"


def test_safe_error_response(client):
    response = client.get("/nonexistent")

    assert response.status_code == 404
    assert response.json == {"error": "Not found"}
