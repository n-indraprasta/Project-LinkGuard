from __future__ import annotations

from fastapi.testclient import TestClient

from app.api.main import create_app
from app.config import Settings
from app.core.detector import URLDetector
from app.core.threat_intel import ThreatIntelManager
from app.db.database import Database
from app.services import AnalysisService
from tests.conftest import FakeModel

HEADERS = {"X-API-Key": "test-api-key"}


def test_health_endpoint(client: TestClient) -> None:
    response = client.get("/health")

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["model"]["available"] is True
    assert payload["database"]["backend"] == "sqlite"


def test_analyze_requires_api_key_when_configured(client: TestClient) -> None:
    payload = {"url": "https://example.com/login"}

    assert client.post("/analyze", json=payload).status_code == 401
    assert (
        client.post(
            "/analyze", json=payload, headers={"X-API-Key": "wrong"}
        ).status_code
        == 401
    )


def test_analyze_and_history_flow(client: TestClient) -> None:
    response = client.post(
        "/analyze",
        headers=HEADERS,
        json={
            "url": "http://login-verify-phish.tk/secure/update?token=secret&user=bob"
        },
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["classification"] == "phishing"
    assert payload["risk_level"] in {"HIGH", "CRITICAL"}
    assert payload["model"]["available"] is True
    assert payload["history_saved"] is True
    assert "secret" not in payload["stored_url"]
    assert "bob" not in payload["stored_url"]
    assert payload["threat_intel"]["connected"] is False
    assert payload["threat_intel"]["status"] == "not_configured"

    history = client.get("/history", headers=HEADERS)
    assert history.status_code == 200
    history_payload = history.json()
    assert history_payload["total"] == 1
    assert history_payload["items"][0]["classification"] == "phishing"
    assert "secret" not in history_payload["items"][0]["url"]

    filtered = client.get(
        "/history",
        headers=HEADERS,
        params={"classification": "phishing"},
    )
    assert filtered.status_code == 200
    assert filtered.json()["total"] == 1

    stats = client.get("/stats", headers=HEADERS)
    assert stats.status_code == 200
    stats_payload = stats.json()
    assert stats_payload["total_scans"] == 1
    assert stats_payload["model"]["available"] is True
    assert stats_payload["model"]["metrics"]["accuracy"] == 0.9


def test_analyze_rejects_invalid_url(client: TestClient) -> None:
    response = client.post(
        "/analyze",
        headers=HEADERS,
        json={"url": "javascript:alert(1)"},
    )

    assert response.status_code == 400
    assert response.json()["detail"]["code"] == "unsupported_scheme"


def test_analyze_rejects_extra_fields(client: TestClient) -> None:
    response = client.post(
        "/analyze",
        headers=HEADERS,
        json={"url": "https://example.com", "unexpected": True},
    )

    assert response.status_code == 422


def test_invalid_history_classification(client: TestClient) -> None:
    response = client.get(
        "/history",
        headers=HEADERS,
        params={"classification": "unknown"},
    )

    assert response.status_code == 400
    assert response.json()["detail"]["code"] == "invalid_classification"


def test_threat_intel_can_be_disabled_per_request(client: TestClient) -> None:
    response = client.post(
        "/analyze",
        headers=HEADERS,
        json={"url": "https://example.com", "use_threat_intel": False},
    )

    assert response.status_code == 200
    assert response.json()["threat_intel"]["disabled_by_request"] is True


def test_api_key_is_optional_when_not_configured() -> None:
    settings = Settings(
        database_url="sqlite:///:memory:",
        api_key=None,
        cors_origins=(),
        threat_intel_enabled=False,
    )
    database = Database(settings.database_url)
    database.init()
    detector = URLDetector(
        FakeModel(),
        ThreatIntelManager(providers=[], enabled=False),
        settings,
    )
    service = AnalysisService(database, detector)
    app = create_app(settings, service)

    with TestClient(app) as client:
        response = client.post("/analyze", json={"url": "https://example.com"})

    assert response.status_code == 200


def test_analyze_save_history_false_skips_storage(client: TestClient) -> None:
    response = client.post(
        "/analyze",
        json={"url": "https://example.com/a", "save_history": False},
        headers=HEADERS,
    )

    assert response.status_code == 200
    assert response.json()["history_saved"] is False
    history = client.get("/history", headers=HEADERS).json()
    assert history["total"] == 0


def test_analyze_is_rate_limited(test_settings: Settings, test_service) -> None:
    from dataclasses import replace

    limited = replace(test_settings, rate_limit_per_minute=2)
    app = create_app(limited, test_service)
    with TestClient(app) as limited_client:
        codes = [
            limited_client.post(
                "/analyze", json={"url": "https://example.com"}, headers=HEADERS
            ).status_code
            for _ in range(3)
        ]

    assert codes == [200, 200, 429]
