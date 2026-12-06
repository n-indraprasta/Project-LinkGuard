"""Shared application service used by both FastAPI and Streamlit fallback."""

from __future__ import annotations

from datetime import datetime, timezone
from functools import lru_cache
from typing import Any

from app.config import Settings, get_settings
from app.core.detector import URLDetector
from app.core.threat_intel import ThreatIntelManager
from app.db.database import Database
from app.logging_config import get_logger
from app.ml.model_loader import SklearnURLModel

logger = get_logger("service")


class AnalysisService:
    def __init__(self, database: Database, detector: URLDetector) -> None:
        self.database = database
        self.detector = detector

    def analyze(
        self,
        url: str,
        use_threat_intel: bool = True,
        save_history: bool = True,
    ) -> dict[str, Any]:
        result = self.detector.analyze(url, use_threat_intel=use_threat_intel)
        if not save_history:
            result["history_saved"] = False
            return result
        try:
            self.database.save_scan(result)
            result["history_saved"] = True
        except Exception as exc:
            logger.exception("Failed to save scan history: %s", type(exc).__name__)
            result["history_saved"] = False
        return result

    def history(
        self,
        limit: int = 50,
        offset: int = 0,
        classification: str | None = None,
        search: str | None = None,
    ) -> dict[str, Any]:
        records, total = self.database.list_scans(
            limit=limit,
            offset=offset,
            classification=classification,
            search=search,
        )
        return {
            "items": [record.to_dict() for record in records],
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    def stats(self) -> dict[str, Any]:
        stats = self.database.get_stats()
        health = self.detector.health()
        model = self.detector.model
        stats.update(
            {
                "model": {
                    "available": health["model_available"],
                    "version": health["model_version"],
                    "trained_at": getattr(model, "trained_at", None),
                    "threshold": health["model_threshold"],
                    "error": health["model_error"],
                    "metrics": getattr(model, "metrics", {}) or {},
                    "top_features": getattr(model, "top_features", []) or [],
                    "dataset": getattr(model, "dataset_info", {}) or {},
                },
                "threat_intel": {
                    "connected": health["threat_intel_connected"],
                    "providers": health["threat_intel_providers"],
                    "enabled": health["threat_intel_enabled"],
                    "send_query": self.detector.threat_intel.send_query,
                },
                "database": {
                    "backend": self.database.engine.dialect.name,
                },
            }
        )
        return stats

    def health(self) -> dict[str, Any]:
        health = self.detector.health()
        database_ok = True
        try:
            self.database.count()
        except Exception:
            database_ok = False
            logger.exception("Database health check failed")

        return {
            "status": "ok" if database_ok else "degraded",
            "app": "LinkGuard",
            "version": "1.0.0",
            "database": {
                "ok": database_ok,
                "backend": self.database.engine.dialect.name,
            },
            "model": {
                "available": health["model_available"],
                "version": health["model_version"],
                "error": health["model_error"],
                "threshold": health["model_threshold"],
            },
            "threat_intel": {
                "connected": health["threat_intel_connected"],
                "providers": health["threat_intel_providers"],
                "enabled": health["threat_intel_enabled"],
            },
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }


def build_service(settings: Settings | None = None) -> AnalysisService:
    settings = settings or get_settings()
    database = Database(settings.database_url, echo=settings.database_echo)
    database.init()
    model = SklearnURLModel(settings.model_path, settings.metrics_path)
    threat_intel = ThreatIntelManager.from_settings(settings)
    detector = URLDetector(model, threat_intel, settings)
    return AnalysisService(database, detector)


@lru_cache(maxsize=1)
def get_local_service() -> AnalysisService:
    """Process-local service used by the Streamlit fallback mode."""

    return build_service()


def reset_local_service() -> None:
    get_local_service.cache_clear()
