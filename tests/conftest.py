from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.api.main import create_app
from app.config import Settings
from app.core.detector import URLDetector
from app.core.threat_intel import ThreatIntelManager
from app.db.database import Database
from app.services import AnalysisService

PROJECT_ROOT = Path(__file__).resolve().parents[1]


class FakeModel:
    """Deterministic model used by API tests; no Joblib load required."""

    def __init__(self, phishing_probability: float = 0.95) -> None:
        self._phishing_probability = phishing_probability

    @property
    def available(self) -> bool:
        return True

    @property
    def version(self) -> str:
        return "fake-rf-v1"

    @property
    def trained_at(self) -> str:
        return "2026-01-01T00:00:00+00:00"

    @property
    def error(self) -> None:
        return None

    @property
    def metrics(self) -> dict[str, Any]:
        return {"accuracy": 0.9, "precision": 0.9, "recall": 0.9, "f1": 0.9}

    @property
    def top_features(self) -> list[dict[str, Any]]:
        return [{"feature": "url_length", "importance": 0.1}]

    @property
    def dataset_info(self) -> dict[str, Any]:
        return {"train_rows": 10, "test_rows": 2, "split_strategy": "test"}

    def predict_proba(self, url: str) -> float:
        if "phish" in url or "login-verify" in url:
            return self._phishing_probability
        return 0.05


@pytest.fixture()
def test_settings() -> Settings:
    return Settings(
        database_url="sqlite:///:memory:",
        database_echo=False,
        api_key="test-api-key",
        cors_origins=(),
        threat_intel_enabled=False,
        model_path=PROJECT_ROOT / "models" / "linkguard_url_rf.joblib",
        metrics_path=PROJECT_ROOT / "models" / "metrics.json",
    )


@pytest.fixture()
def test_service(test_settings: Settings) -> AnalysisService:
    database = Database(test_settings.database_url)
    database.init()
    detector = URLDetector(
        FakeModel(),
        ThreatIntelManager(providers=[], enabled=False),
        test_settings,
    )
    return AnalysisService(database, detector)


@pytest.fixture()
def client(test_settings: Settings, test_service: AnalysisService) -> TestClient:
    app = create_app(test_settings, test_service)
    with TestClient(app) as test_client:
        yield test_client
