"""Detection engine orchestration: validation -> features -> model -> risk."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from app.config import Settings, get_settings
from app.core.features import analyze_url
from app.core.risk import assess_risk
from app.core.threat_intel import ThreatIntelManager
from app.core.url_validator import sanitize_text
from app.logging_config import get_logger
from app.ml.model_loader import URLModel

logger = get_logger("detector")

DISCLAIMER = (
    "LinkGuard is decision support only. No phishing detector is 100% accurate; "
    "verify important links through official channels."
)


class URLDetector:
    """Stateless URL detector (safe to share between requests)."""

    def __init__(
        self,
        model: URLModel,
        threat_intel: ThreatIntelManager,
        settings: Settings | None = None,
    ) -> None:
        self._model = model
        self._threat_intel = threat_intel
        self._settings = settings or get_settings()

    @property
    def model(self) -> URLModel:
        return self._model

    @property
    def threat_intel(self) -> ThreatIntelManager:
        return self._threat_intel

    def analyze(self, raw_url: str, use_threat_intel: bool = True) -> dict[str, Any]:
        """Analyze a URL without ever fetching or opening it."""

        analysis = analyze_url(raw_url, max_length=self._settings.max_url_length)

        model_available = bool(self._model.available)
        probability: float | None = None
        model_error: str | None = getattr(self._model, "error", None)
        if model_available:
            probability = self._model.predict_proba(analysis.normalized.url)
            if probability is None:
                model_available = False
                model_error = "Model loaded but prediction failed for this URL."

        threat_intel = self._threat_intel.check(
            analysis.normalized.url, use_threat_intel=use_threat_intel
        )

        assessment = assess_risk(
            analysis,
            model_probability=probability,
            model_available=model_available,
            threat_intel=threat_intel,
            model_threshold=self._settings.model_probability_threshold,
        )

        scan_id = uuid.uuid4().hex
        scanned_at = datetime.now(timezone.utc).isoformat()
        safe_url = sanitize_text(analysis.normalized.url, max_length=2048)

        result: dict[str, Any] = {
            "scan_id": scan_id,
            "submitted_url": safe_url,
            "normalized_url": safe_url,
            "stored_url": analysis.normalized.redacted_url,
            "classification": assessment.classification,
            "risk_score": assessment.score,
            "risk_level": assessment.level,
            "reasons": [reason.to_dict() for reason in assessment.reasons],
            "recommendations": list(assessment.recommendations),
            "features": dict(analysis.features),
            "indicators": {
                "keyword_hits": list(analysis.keyword_hits),
                "brand_hits": list(analysis.brand_hits),
                "suspicious_tld": analysis.suspicious_tld,
                "shortener": analysis.shortener,
                "executable_extension": analysis.executable_extension,
                "sensitive_query_keys": list(analysis.sensitive_query_keys),
                "is_ip_address": analysis.normalized.is_ip,
                "is_private_host": analysis.normalized.is_private,
                "had_userinfo": analysis.normalized.had_userinfo,
                "scheme_inferred": analysis.normalized.scheme_inferred,
                "registrable_domain": analysis.normalized.registrable_domain,
            },
            "model": {
                "available": model_available,
                "version": self._model.version if model_available else None,
                "trained_at": getattr(self._model, "trained_at", None)
                if model_available
                else None,
                "phishing_probability": (
                    round(float(probability), 6) if probability is not None else None
                ),
                "prediction": assessment.model_prediction,
                "threshold": self._settings.model_probability_threshold,
                "error": None if model_available else model_error,
            },
            "threat_intel": threat_intel.to_public_dict(),
            "degraded": not model_available,
            "scanned_at": scanned_at,
            "disclaimer": DISCLAIMER,
        }

        logger.info(
            "Scan %s completed: classification=%s score=%s level=%s model=%s ti=%s",
            scan_id,
            assessment.classification,
            assessment.score,
            assessment.level,
            "available" if model_available else "unavailable",
            threat_intel.status,
        )
        return result

    def health(self) -> dict[str, Any]:
        """Return model and threat-intelligence availability for /health."""

        model_available = bool(self._model.available)
        return {
            "model_available": model_available,
            "model_version": self._model.version if model_available else None,
            "model_error": getattr(self._model, "error", None),
            "model_threshold": self._settings.model_probability_threshold,
            "threat_intel_connected": self._threat_intel.connected,
            "threat_intel_providers": list(self._threat_intel.provider_names),
            "threat_intel_enabled": self._threat_intel.enabled,
        }
