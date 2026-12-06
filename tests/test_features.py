from __future__ import annotations

import math

from app.core.constants import FEATURE_NAMES
from app.core.features import analyze_url, extract_feature_vector


def test_feature_vector_matches_declared_names() -> None:
    vector = extract_feature_vector("https://www.example.com/login?next=/home")

    assert len(vector) == len(FEATURE_NAMES)
    assert all(isinstance(value, float) for value in vector)
    assert all(math.isfinite(value) for value in vector)


def test_keywords_and_suspicious_tld_are_detected() -> None:
    analysis = analyze_url("http://login-verify-account.tk/secure/update")

    assert "login" in analysis.keyword_hits
    assert "verify" in analysis.keyword_hits
    assert analysis.suspicious_tld == "tk"
    assert analysis.features["has_suspicious_tld"] == 1.0


def test_official_brand_domain_is_not_brand_impersonation() -> None:
    analysis = analyze_url("https://www.paypal.com/signin")

    assert analysis.brand_hits == ()
    assert analysis.features["brand_impersonation"] == 0.0


def test_brand_in_deceptive_subdomain_is_flagged() -> None:
    analysis = analyze_url("https://paypal.com.account-verify.example/login")

    assert "paypal" in analysis.brand_hits
    assert analysis.features["brand_impersonation"] == 1.0


def test_private_ip_and_shortener_indicators() -> None:
    private = analyze_url("http://192.168.1.1/login")
    short = analyze_url("https://bit.ly/abc123")

    assert private.normalized.is_ip is True
    assert private.normalized.is_private is True
    assert private.features["has_ip_address"] == 1.0
    assert short.shortener == "bit.ly"
    assert short.features["is_shortener"] == 1.0


def test_executable_extension_is_detected() -> None:
    analysis = analyze_url("https://example.com/download/invoice.exe")

    assert analysis.executable_extension == "exe"
    assert analysis.features["has_executable_extension"] == 1.0


def test_sensitive_query_values_are_redacted() -> None:
    analysis = analyze_url(
        "https://example.com/login?password=secret&token=abc&q=hello"
    )

    assert "password" in analysis.sensitive_query_keys
    assert "token" in analysis.sensitive_query_keys
    assert "secret" not in analysis.normalized.redacted_url
    assert "abc" not in analysis.normalized.redacted_url
    assert "hello" not in analysis.normalized.redacted_url
    assert "q=***" in analysis.normalized.redacted_url


def test_unicode_host_metadata() -> None:
    analysis = analyze_url("https://münchen.de/")

    assert analysis.normalized.had_unicode_host is True
    assert analysis.normalized.hostname.startswith("xn--")
    assert analysis.features["has_unicode_host"] == 1.0
