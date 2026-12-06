from __future__ import annotations

from pathlib import Path

import pytest

from app.ml.model_loader import SklearnURLModel

PROJECT_ROOT = Path(__file__).resolve().parents[1]
MODEL_PATH = PROJECT_ROOT / "models" / "linkguard_url_rf.joblib"
METRICS_PATH = PROJECT_ROOT / "models" / "metrics.json"


@pytest.mark.skipif(
    not MODEL_PATH.exists(), reason="Trained model artifact is not present."
)
def test_trained_artifact_loads_and_predicts() -> None:
    model = SklearnURLModel(MODEL_PATH, METRICS_PATH)

    assert model.available is True
    assert model.version
    assert model.metrics.get("accuracy", 0.0) > 0.5

    probability = model.predict_proba("https://www.example.com/login")
    assert probability is not None
    assert 0.0 <= probability <= 1.0
