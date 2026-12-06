"""Hybrid risk scoring and human-readable explanations."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from app.core.constants import (
    CLASSIFICATION_LABELS,
    MAX_RECOMMENDATIONS,
    MAX_REASONS,
    RISK_BOUNDARIES,
)
from app.core.features import URLAnalysis

if TYPE_CHECKING:  # pragma: no cover - typing only
    from app.core.threat_intel import ThreatIntelResult


MODEL_WEIGHT = 75.0
MAX_HEURISTIC_CONTRIBUTION = 25.0
MAX_HEURISTIC_ONLY_SCORE = 49
THREAT_INTEL_MIN_SCORE = 92
HTTP_PENALTY_POINTS = 12


@dataclass(frozen=True)
class RiskReason:
    category: str
    severity: str
    points: int
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "severity": self.severity,
            "points": self.points,
            "message": self.message,
        }


@dataclass(frozen=True)
class RiskAssessment:
    score: int
    level: str
    classification: str
    reasons: tuple[RiskReason, ...]
    recommendations: tuple[str, ...]
    heuristic_points_raw: int
    model_probability: float | None
    model_available: bool
    model_prediction: str | None
    threat_intel_malicious: bool | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "risk_score": self.score,
            "risk_level": self.level,
            "classification": self.classification,
            "reasons": [reason.to_dict() for reason in self.reasons],
            "recommendations": list(self.recommendations),
            "heuristic_points_raw": self.heuristic_points_raw,
            "model_probability": self.model_probability,
            "model_available": self.model_available,
            "model_prediction": self.model_prediction,
            "threat_intel_malicious": self.threat_intel_malicious,
        }


def level_for_score(score: int) -> str:
    """Map a 0-100 score to the documented four-level scale."""

    clamped = max(0, min(100, int(score)))
    for upper_bound, level in RISK_BOUNDARIES:
        if clamped <= upper_bound:
            return level
    return "CRITICAL"


def _severity_for_points(points: int) -> str:
    if points >= 15:
        return "high"
    if points >= 8:
        return "medium"
    if points >= 3:
        return "low"
    return "info"


def _add(
    reasons: list[RiskReason],
    category: str,
    points: int,
    message: str,
    severity: str | None = None,
) -> None:
    if points <= 0 and severity is None:
        severity = "info"
    reasons.append(
        RiskReason(
            category=category,
            severity=severity or _severity_for_points(points),
            points=max(0, int(points)),
            message=message,
        )
    )


def _heuristic_reasons(analysis: URLAnalysis) -> tuple[list[RiskReason], int]:
    features = analysis.features
    normalized = analysis.normalized
    reasons: list[RiskReason] = []
    raw_points = 0

    def rule(points: int, message: str, severity: str | None = None) -> None:
        nonlocal raw_points
        raw_points += points
        _add(reasons, "heuristic", points, message, severity)

    if normalized.is_private:
        rule(
            20,
            "Host is a private, loopback, link-local, or reserved address (an internal target).",
            "critical",
        )
    if normalized.is_ip:
        rule(
            25,
            "URL uses a raw IP address instead of a domain name.",
            "high",
        )
    if normalized.had_userinfo:
        rule(
            12,
            "URL embeds credentials or userinfo before the host ('@'), which can disguise the real destination.",
            "high",
        )
    if features["has_punycode"] or features["has_unicode_host"]:
        rule(
            10,
            "Host uses punycode or Unicode characters that can disguise the real domain.",
            "medium",
        )
    if analysis.suspicious_tld:
        rule(
            10,
            f"Uses .{analysis.suspicious_tld}, a top-level domain frequently abused for phishing.",
            "medium",
        )
    if analysis.brand_hits:
        brands = ", ".join(analysis.brand_hits[:3])
        rule(
            10,
            f"Mentions brand name(s) ({brands}) but is not hosted on an official brand domain.",
            "high",
        )
    if analysis.shortener:
        rule(
            8,
            f"Uses the URL shortener {analysis.shortener}, which hides the final destination.",
            "medium",
        )

    subdomains = int(features["num_subdomains"])
    if subdomains >= 3:
        rule(
            7,
            f"Host has {subdomains} subdomains, a common pattern in deceptive URLs.",
            "medium",
        )
    elif subdomains == 2:
        rule(3, "Host has two subdomains; verify which part is the real domain.", "low")

    hyphens_host = int(features["num_hyphens_host"])
    if hyphens_host >= 3:
        rule(6, f"Hostname contains {hyphens_host} hyphens.", "medium")
    elif hyphens_host >= 1:
        rule(2, "Hostname contains a hyphen; confirm the registrable domain.", "low")

    if features["num_dots"] >= 4:
        rule(4, "URL contains an unusually high number of dots.", "low")

    url_length = int(features["url_length"])
    if url_length > 120:
        rule(6, f"URL is very long ({url_length} characters).", "medium")
    elif url_length > 75:
        rule(3, f"URL is longer than typical ({url_length} characters).", "low")

    if analysis.keyword_hits:
        shown = ", ".join(analysis.keyword_hits[:5])
        keyword_points = min(6, 2 * len(analysis.keyword_hits))
        rule(
            keyword_points,
            f"Contains {len(analysis.keyword_hits)} suspicious keyword(s): {shown}. "
            "A keyword alone does not prove phishing.",
            "low",
        )

    encoded_count = int(
        features["encoded_char_ratio"] * max(1, int(features["url_length"]))
    )
    if encoded_count >= 5:
        rule(5, "URL contains multiple percent-encoded sequences.", "medium")
    elif encoded_count >= 1:
        rule(2, "URL contains percent-encoded characters.", "low")

    if features["has_double_slash_path"]:
        rule(4, "URL path contains a double slash ('//').", "medium")
    if features["unusual_port"]:
        rule(5, "URL uses a non-standard network port.", "medium")
    if features["path_depth"] >= 4:
        rule(4, "URL path is unusually deep.", "low")
    if analysis.executable_extension:
        rule(
            8,
            f"URL path ends with a potentially executable file extension (.{analysis.executable_extension}).",
            "high",
        )
    if features["num_query_params"] >= 5:
        rule(3, "URL contains many query parameters.", "low")
    if analysis.sensitive_query_keys:
        keys = ", ".join(analysis.sensitive_query_keys[:4])
        rule(
            5,
            f"URL includes sensitive-looking query parameter name(s): {keys}. "
            "Values are redacted from stored history.",
            "medium",
        )
    if features["hostname_entropy"] > 4.0 and features["hostname_length"] > 15:
        rule(3, "Hostname has high character entropy, which can indicate a generated domain.", "low")
    if features["longest_host_token"] > 25:
        rule(3, "Hostname contains an unusually long label.", "low")
    hostname_length = max(1, int(features["hostname_length"]))
    if (
        features["num_digits_host"] / hostname_length > 0.3
        and hostname_length >= 10
    ):
        rule(3, "Hostname contains an unusually high proportion of digits.", "low")
    if features["num_special_chars"] >= 5:
        rule(2, "URL contains many special characters.", "low")
    if normalized.scheme == "http" and not normalized.scheme_inferred:
        rule(
            HTTP_PENALTY_POINTS,
            "URL uses plain HTTP rather than HTTPS. HTTP is less private and is a "
            "meaningful phishing risk signal, though it is not proof by itself.",
            "medium",
        )

    medium_or_higher = sum(1 for reason in reasons if reason.points >= 8)
    if medium_or_higher >= 3:
        rule(
            10,
            "Several independent suspicious indicators are present at the same time.",
            "high",
        )
    elif medium_or_higher >= 2:
        rule(
            6,
            "Multiple independent suspicious indicators are present.",
            "medium",
        )

    return reasons, raw_points


def _threat_intel_reasons(
    threat_intel: "ThreatIntelResult | None",
) -> list[RiskReason]:
    reasons: list[RiskReason] = []
    if threat_intel is None or not threat_intel.connected:
        _add(
            reasons,
            "info",
            0,
            "No external threat-intelligence provider is configured; no reputation lookup was performed.",
            "info",
        )
        return reasons

    if threat_intel.disabled_by_request:
        _add(
            reasons,
            "info",
            0,
            "Threat intelligence is configured but was disabled for this scan.",
            "info",
        )
        return reasons

    if threat_intel.malicious:
        providers = ", ".join(threat_intel.providers) or "a threat-intelligence provider"
        detail = ""
        if threat_intel.matches:
            threat_types = sorted(
                {
                    str(match.get("threat_type") or match.get("threat") or "malicious")
                    for match in threat_intel.matches
                    if isinstance(match, dict)
                }
            )
            if threat_types:
                detail = f" ({', '.join(threat_types[:3])})"
        _add(
            reasons,
            "threat_intel",
            100,
            f"Confirmed malicious by {providers}{detail}. This is a threat-intelligence finding, "
            "not just a model prediction.",
            "critical",
        )
    elif threat_intel.queried:
        _add(
            reasons,
            "threat_intel",
            0,
            "Threat-intelligence providers returned no match. A clean lookup does not prove the URL is safe.",
            "info",
        )

    for error in threat_intel.errors[:3]:
        _add(
            reasons,
            "threat_intel",
            0,
            f"Threat-intelligence lookup issue: {error}",
            "medium",
        )
    return reasons


def _build_recommendations(
    classification: str,
    analysis: URLAnalysis,
    model_available: bool,
    threat_intel: "ThreatIntelResult | None",
) -> tuple[str, ...]:
    recommendations: list[str] = []

    def add(message: str) -> None:
        if message not in recommendations:
            recommendations.append(message)

    if classification == "phishing":
        add("Do not enter credentials, payment details, or one-time codes on this site.")
        add("Close the page and reach the official service by typing its domain manually.")
        add("If you already entered credentials, change the password and contact the provider.")
    elif classification == "suspicious":
        add("Verify the domain through an official channel before interacting with this site.")
        add("Avoid signing in or downloading files until you have independently confirmed the site.")
    else:
        add("Still verify the domain and organization before sharing sensitive information.")
        add("HTTPS encrypts traffic but does not by itself prove that a site is legitimate.")

    if analysis.normalized.is_ip:
        add("Prefer services that use a recognizable domain name instead of a raw IP address.")
    if analysis.normalized.is_private:
        add("Do not open links that target private or internal network addresses.")
    if analysis.brand_hits:
        add("Navigate to the brand's official website directly instead of following this link.")
    if analysis.shortener:
        add("Expand the short link using a trusted tool or go directly to the official destination.")
    if analysis.suspicious_tld:
        add("Be cautious with high-abuse top-level domains; verify the organization independently.")
    if analysis.executable_extension:
        add("Do not download or open executable files from unverified links.")
    if threat_intel is not None and threat_intel.malicious:
        add("Avoid this URL: a threat-intelligence provider has reported it as malicious.")
    if threat_intel is not None and not threat_intel.connected:
        add("Optionally configure a threat-intelligence API key for an additional reputation signal.")
    if not model_available:
        add("Train the URL model (python scripts/train_model.py) to enable ML-based scoring.")

    add("Treat LinkGuard as decision support; no detector is 100% accurate.")
    return tuple(recommendations[:MAX_RECOMMENDATIONS])


def assess_risk(
    analysis: URLAnalysis,
    model_probability: float | None,
    model_available: bool,
    threat_intel: "ThreatIntelResult | None" = None,
    model_threshold: float = 0.5,
) -> RiskAssessment:
    """Combine the ML probability, URL heuristics, and threat intelligence."""

    reasons, raw_heuristic_points = _heuristic_reasons(analysis)
    probability: float | None = None
    model_prediction: str | None = None

    if model_available and model_probability is not None:
        probability = max(0.0, min(1.0, float(model_probability)))
        model_prediction = "phishing" if probability >= model_threshold else "legitimate"
        model_points = int(round(probability * MODEL_WEIGHT))
        severity = (
            "high"
            if probability >= 0.75
            else "medium"
            if probability >= 0.4
            else "low"
        )
        _add(
            reasons,
            "model",
            model_points,
            f"Random Forest model estimated a {probability * 100:.1f}% phishing probability "
            f"(threshold {model_threshold * 100:.0f}%). Prediction: {model_prediction}.",
            severity,
        )
    else:
        _add(
            reasons,
            "info",
            0,
            "Machine-learning model is unavailable; this scan uses heuristic-only scoring.",
            "info",
        )

    if analysis.normalized.scheme == "https":
        _add(
            reasons,
            "info",
            0,
            "HTTPS is present. Transport encryption alone does not prove that a site is legitimate.",
            "info",
        )

    reasons.extend(_threat_intel_reasons(threat_intel))

    heuristic_contribution = min(raw_heuristic_points, MAX_HEURISTIC_CONTRIBUTION)
    if raw_heuristic_points > MAX_HEURISTIC_CONTRIBUTION:
        _add(
            reasons,
            "info",
            0,
            "Heuristic indicators were capped at 25 points so they cannot dominate the final score.",
            "info",
        )

    if model_available and probability is not None:
        score = int(round(probability * MODEL_WEIGHT + heuristic_contribution))
    else:
        score = min(MAX_HEURISTIC_ONLY_SCORE, int(round(raw_heuristic_points)))

    threat_malicious = bool(threat_intel.malicious) if threat_intel else None
    if threat_malicious:
        score = max(score, THREAT_INTEL_MIN_SCORE)

    score = max(0, min(100, score))
    level = level_for_score(score)

    if threat_malicious:
        classification = "phishing"
    elif model_available and score >= 50:
        classification = "phishing"
    elif score >= 25:
        classification = "suspicious"
    else:
        classification = "legitimate"

    if classification not in CLASSIFICATION_LABELS:  # defensive
        classification = "suspicious"

    category_order = {"threat_intel": 0, "model": 1, "heuristic": 2, "info": 3}
    reasons.sort(key=lambda r: (category_order.get(r.category, 9), -r.points))
    trimmed_reasons = tuple(reasons[:MAX_REASONS])

    recommendations = _build_recommendations(
        classification, analysis, model_available, threat_intel
    )

    return RiskAssessment(
        score=score,
        level=level,
        classification=classification,
        reasons=trimmed_reasons,
        recommendations=recommendations,
        heuristic_points_raw=raw_heuristic_points,
        model_probability=probability,
        model_available=model_available,
        model_prediction=model_prediction,
        threat_intel_malicious=threat_malicious,
    )

