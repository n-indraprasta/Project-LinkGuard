from __future__ import annotations

import pytest

from app.core.features import analyze_url
from app.core.risk import (
    MAX_HEURISTIC_ONLY_SCORE,
    THREAT_INTEL_MIN_SCORE,
    assess_risk,
    level_for_score,
)
from app.core.threat_intel import ThreatIntelResult


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0, "LOW"),
        (24, "LOW"),
        (25, "MEDIUM"),
        (49, "MEDIUM"),
        (50, "HIGH"),
        (74, "HIGH"),
        (75, "CRITICAL"),
        (100, "CRITICAL"),
    ],
)
def test_risk_level_boundaries(score: int, expected: str) -> None:
    assert level_for_score(score) == expected


def test_clean_model_result_is_low_risk() -> None:
    analysis = analyze_url("https://www.example.com/")
    assessment = assess_risk(analysis, 0.05, True, None)

    assert assessment.score < 25
    assert assessment.level == "LOW"
    assert assessment.classification == "legitimate"
    assert assessment.model_prediction == "legitimate"


def test_heuristics_alone_cannot_reach_phishing() -> None:
    analysis = analyze_url(
        "http://login-verify-account.tk/secure/update?token=abc"
    )
    assessment = assess_risk(analysis, None, False, None)

    assert assessment.score <= MAX_HEURISTIC_ONLY_SCORE
    assert assessment.classification != "phishing"
    assert assessment.level in {"LOW", "MEDIUM"}


def test_model_probability_can_make_a_phishing_classification() -> None:
    analysis = analyze_url("https://www.example.com/")
    assessment = assess_risk(analysis, 0.9, True, None)

    assert assessment.score >= 50
    assert assessment.classification == "phishing"
    assert assessment.level in {"HIGH", "CRITICAL"}


def test_threat_intel_confirmation_forces_critical_phishing() -> None:
    analysis = analyze_url("https://www.example.com/")
    threat_intel = ThreatIntelResult(
        connected=True,
        queried=True,
        malicious=True,
        providers=("fake_provider",),
        matches=({"provider": "fake_provider", "threat_type": "SOCIAL_ENGINEERING"},),
    )
    assessment = assess_risk(analysis, 0.01, True, threat_intel)

    assert assessment.score >= THREAT_INTEL_MIN_SCORE
    assert assessment.level == "CRITICAL"
    assert assessment.classification == "phishing"
    assert assessment.threat_intel_malicious is True
    assert any(reason.category == "threat_intel" for reason in assessment.reasons)


def test_clean_threat_intel_does_not_prove_safety() -> None:
    analysis = analyze_url("https://www.example.com/")
    threat_intel = ThreatIntelResult(
        connected=True,
        queried=True,
        malicious=False,
        providers=("fake_provider",),
    )
    assessment = assess_risk(analysis, 0.5, True, threat_intel)

    assert assessment.threat_intel_malicious is False
    assert any(
        "does not prove" in reason.message for reason in assessment.reasons
    )
