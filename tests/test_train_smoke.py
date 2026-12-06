from __future__ import annotations

from pathlib import Path

import pandas as pd

from app.ml.model_loader import SklearnURLModel
from app.ml.train import train_model


def test_training_pipeline_smoke(tmp_path: Path) -> None:
    rows = []
    for index in range(50):
        rows.append(
            {
                "url": f"https://www.example{index}.com/page/{index}",
                "label": 0,
                "domain": f"example{index}.com",
            }
        )
        rows.append(
            {
                "url": f"http://login-verify-account{index}.tk/secure/update?token=t{index}",
                "label": 1,
                "domain": f"login-verify-account{index}.tk",
            }
        )

    frame = pd.DataFrame(rows)
    model_path = tmp_path / "model.joblib"
    metrics_path = tmp_path / "metrics.json"

    result = train_model(
        frame,
        model_path=model_path,
        metrics_path=metrics_path,
        n_estimators=20,
        max_features=1000,
        test_size=0.25,
        seed=7,
        split_strategy="random",
    )

    assert model_path.exists()
    assert metrics_path.exists()
    assert "metrics" in result.artifact
    assert result.artifact["metrics"]["test_rows"] > 0
    assert 0.0 <= result.artifact["metrics"]["accuracy"] <= 1.0

    model = SklearnURLModel(model_path, metrics_path)
    probability = model.predict_proba("http://login-verify-account1.tk/secure/update")
    assert model.available is True
    assert probability is not None
    assert 0.0 <= probability <= 1.0
