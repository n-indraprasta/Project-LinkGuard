"""Graceful loading of the trained URL phishing model."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any, Protocol

import joblib

from app.logging_config import get_logger

logger = get_logger("model")

MODEL_ARTIFACT_VERSION = 1


class URLModel(Protocol):
    """Minimal interface used by the detection engine."""

    @property
    def available(self) -> bool: ...

    @property
    def version(self) -> str | None: ...

    @property
    def metrics(self) -> dict[str, Any]: ...

    def predict_proba(self, url: str) -> float | None: ...


def read_metrics_file(path: Path) -> dict[str, Any]:
    try:
        if path.exists():
            with path.open("r", encoding="utf-8") as handle:
                data = json.load(handle)
            return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        logger.warning("Could not read metrics file at %s", path)
    return {}


class SklearnURLModel:
    """Lazy, thread-safe wrapper around the Joblib model artifact."""

    def __init__(self, model_path: Path, metrics_path: Path | None = None) -> None:
        self._model_path = Path(model_path)
        self._metrics_path = Path(metrics_path) if metrics_path else None
        self._lock = threading.Lock()
        self._loaded = False
        self._pipeline: Any = None
        self._artifact: dict[str, Any] = {}
        self._mtime: float | None = None
        self._error: str | None = None

    def _load_locked(self) -> None:
        if not self._model_path.exists():
            self._loaded = True
            self._pipeline = None
            self._artifact = {}
            self._error = (
                f"Model file not found: {self._model_path}. "
                "Run python scripts/train_model.py to train it."
            )
            return

        try:
            artifact = joblib.load(self._model_path)
        except Exception as exc:  # joblib can raise many exception types
            self._loaded = True
            self._pipeline = None
            self._artifact = {}
            self._error = f"Model could not be loaded ({type(exc).__name__})."
            logger.error("Failed to load model: %s", type(exc).__name__)
            return

        if isinstance(artifact, dict) and "pipeline" in artifact:
            pipeline = artifact["pipeline"]
            metadata = dict(artifact)
        else:
            pipeline = artifact
            metadata = {}

        self._pipeline = pipeline
        self._artifact = metadata
        self._error = None
        self._loaded = True
        try:
            self._mtime = self._model_path.stat().st_mtime
        except OSError:
            self._mtime = None
        logger.info(
            "Loaded URL model version=%s",
            metadata.get("model_version", "unknown"),
        )

    def _maybe_reload(self) -> None:
        with self._lock:
            if not self._loaded:
                self._load_locked()
                return
            try:
                mtime = self._model_path.stat().st_mtime
            except OSError:
                mtime = None
            if mtime != self._mtime:
                self._loaded = False
                self._load_locked()

    @property
    def available(self) -> bool:
        self._maybe_reload()
        return self._pipeline is not None

    @property
    def error(self) -> str | None:
        self._maybe_reload()
        return self._error

    @property
    def version(self) -> str | None:
        self._maybe_reload()
        value = self._artifact.get("model_version")
        return str(value) if value is not None else None

    @property
    def trained_at(self) -> str | None:
        self._maybe_reload()
        value = self._artifact.get("trained_at")
        return str(value) if value is not None else None

    @property
    def metrics(self) -> dict[str, Any]:
        self._maybe_reload()
        metrics = self._artifact.get("metrics")
        if isinstance(metrics, dict) and metrics:
            return metrics
        if self._metrics_path is not None:
            return read_metrics_file(self._metrics_path)
        return {}

    @property
    def top_features(self) -> list[dict[str, Any]]:
        self._maybe_reload()
        value = self._artifact.get("top_features")
        return value if isinstance(value, list) else []

    @property
    def dataset_info(self) -> dict[str, Any]:
        self._maybe_reload()
        value = self._artifact.get("dataset")
        return value if isinstance(value, dict) else {}

    @property
    def model_path(self) -> Path:
        return self._model_path

    def predict_proba(self, url: str) -> float | None:
        self._maybe_reload()
        if self._pipeline is None:
            return None
        try:
            probabilities = self._pipeline.predict_proba([url])[0]
        except Exception as exc:
            logger.warning("Model prediction failed: %s", type(exc).__name__)
            return None

        classes = list(getattr(self._pipeline, "classes_", []))
        if not classes:
            return None
        if 1 in classes:
            index = classes.index(1)
        elif len(classes) == 1:
            index = 0
        else:
            index = len(classes) - 1
        try:
            return float(probabilities[index])
        except (TypeError, IndexError, ValueError):
            return None
