from __future__ import annotations

import pytest

from app.core.url_validator import (
    URLValidationError,
    is_blocked_hostname,
    is_private_ip,
    normalize_url,
    redact_url_for_storage,
    validate_url,
)


def test_scheme_less_url_is_inferred_as_https() -> None:
    result = validate_url("example.com/login")

    assert result.valid
    assert result.url is not None
    assert result.url.url == "https://example.com/login"
    assert result.url.scheme_inferred is True


@pytest.mark.parametrize("value", ["javascript:alert(1)", "file:///etc/passwd", "data:text/html,x"])
def test_dangerous_schemes_are_rejected(value: str) -> None:
    result = validate_url(value)

    assert not result.valid
    assert result.error_code == "unsupported_scheme"


def test_whitespace_and_invalid_ports_are_rejected() -> None:
    assert validate_url("https://exa mple.com").error_code == "whitespace_in_url"
    assert validate_url("https://example.com:99999").error_code == "invalid_port"


def test_userinfo_is_stripped_and_flagged() -> None:
    result = validate_url("http://user:pass@example.com/path?a=1")

    assert result.valid
    assert result.url is not None
    assert result.url.url == "http://example.com/path?a=1"
    assert result.url.had_userinfo is True
    assert "user" not in result.url.url


def test_private_ip_and_loopback_are_flagged() -> None:
    result = validate_url("http://192.168.1.10/login")

    assert result.valid
    assert result.url is not None
    assert result.url.is_ip is True
    assert result.url.is_private is True


def test_unicode_host_is_punycoded() -> None:
    result = validate_url("https://münchen.de/")

    assert result.valid
    assert result.url is not None
    assert result.url.had_unicode_host is True
    assert result.url.hostname.startswith("xn--")


def test_redaction_removes_credentials_and_sensitive_query_values() -> None:
    redacted = redact_url_for_storage(
        "https://user:pass@example.com/path?token=secret&q=hello#fragment"
    )

    assert "user" not in redacted
    assert "pass" not in redacted
    assert "secret" not in redacted
    assert "hello" not in redacted
    assert "fragment" not in redacted
    assert "q=***" in redacted


def test_normalize_url_raises_for_invalid_input() -> None:
    with pytest.raises(URLValidationError):
        normalize_url("javascript:alert(1)")


class TestNumericIpLiteralSecurity:
    """Numeric IPv4 literals must be resolved through the same parser every
    security gate uses, so loopback/private forms are flagged identically to
    dotted-decimal form."""

    @pytest.mark.parametrize(
        "value",
        [
            "2130706433",   # decimal integer -> 127.0.0.1
            "0x7f000001",   # hexadecimal -> 127.0.0.1
            "017700000001",  # leading-zero octal -> 127.0.0.1
            "127.0.0.1",    # dotted-decimal
        ],
    )
    def test_loopback_numeric_ip_is_flagged(self, value: str) -> None:
        assert is_private_ip(value) is True
        assert is_blocked_hostname(value) is True

    def test_global_public_ip_is_not_flagged_private(self) -> None:
        assert is_private_ip("8.8.8.8") is False
        assert is_private_ip("1.1.1.1") is False
        assert is_private_ip("2001:db8::1") is False
        assert is_blocked_hostname("8.8.8.8") is False
        assert is_blocked_hostname("1.1.1.1") is False
