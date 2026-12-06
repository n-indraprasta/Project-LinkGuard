"""URL validation, normalization, and defensive SSRF helpers.

LinkGuard never fetches or opens a submitted URL. The helpers in this module
are still written defensively so any future server-side inspection feature can
reuse them without accidentally allowing SSRF.
"""

from __future__ import annotations

import html
import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from app.core.constants import (
    BLOCKED_HOSTNAMES,
    MULTI_PART_SUFFIXES,
    SENSITIVE_QUERY_KEYS,
)
from app.core.psl import (
    is_public_suffix as psl_is_public_suffix,
    registrable_domain as psl_registrable_domain,
)

SUPPORTED_SCHEMES = frozenset({"http", "https"})
DANGEROUS_SCHEMES = frozenset(
    {
        "javascript",
        "data",
        "file",
        "vbscript",
        "about",
        "blob",
        "chrome",
        "chrome-extension",
        "moz-extension",
        "ws",
        "wss",
        "ftp",
        "ftps",
        "sftp",
        "ssh",
        "telnet",
        "smb",
        "mailto",
        "tel",
        "sms",
        "bitcoin",
        "magnet",
        "gopher",
        "dict",
        "ldap",
        "jar",
        "view-source",
    }
)

_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):")
_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_EXTRA_BLOCKED_NETWORKS = (
    ipaddress.ip_network("100.64.0.0/10"),  # carrier-grade NAT
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)


class URLValidationError(ValueError):
    """Raised when a URL cannot be safely normalized."""

    def __init__(self, message: str, code: str = "invalid_url") -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class NormalizedURL:
    """A parsed, normalized URL plus defensive metadata."""

    original: str
    url: str
    scheme: str
    hostname: str
    port: int | None
    path: str
    query: str
    had_userinfo: bool
    had_fragment: bool
    had_unicode_host: bool
    scheme_inferred: bool
    is_ip: bool
    is_private: bool
    tld: str
    registrable_domain: str

    @property
    def host_for_url(self) -> str:
        return f"[{self.hostname}]" if ":" in self.hostname else self.hostname

    @property
    def redacted_url(self) -> str:
        return redact_url_for_storage(self.url)


@dataclass(frozen=True)
class ValidationResult:
    valid: bool
    url: NormalizedURL | None = None
    error: str | None = None
    error_code: str | None = None


def _has_control_or_format_chars(value: str) -> bool:
    return any(
        unicodedata.category(ch).startswith("C") for ch in value
    )


def _parse_ip_alternative(value: str) -> "ipaddress.IPv4Address":
    """Parse an IPv4 literal given as dotted-decimal, decimal integer,
    hexadecimal, octal, or binary notation.

    Returns an IPv4Address. Raises ValueError when the value is not a valid
    IPv4 literal in any of the supported representations.
    """
    text = value.strip()
    if not text:
        raise ValueError("empty IP literal")

    low = text.lower()
    if low.startswith("0x"):
        return ipaddress.IPv4Address(int(text[2:], 16))
    if low.startswith("0b"):
        return ipaddress.IPv4Address(int(text[2:], 2))
    if low.startswith("0o"):
        return ipaddress.IPv4Address(int(text[2:], 8))
    # bare octal literal, e.g. 017700000001
    if text.startswith("0") and "." not in text:
        return ipaddress.IPv4Address(int(text, 8))
    # decimal integer 2130706433 or dotted-decimal 127.0.0.1
    if text.isdigit():
        return ipaddress.IPv4Address(int(text))
    return ipaddress.IPv4Address(text)


def _looks_like_ip(value: str) -> bool:
    try:
        _parse_ip_alternative(value.strip("[]"))
        return True
    except ValueError:
        return False


def _ensure_scheme(raw: str) -> tuple[str, bool]:
    """Return a URL with a scheme and whether the scheme was inferred."""

    if raw.startswith("//"):
        return f"https:{raw}", True

    scheme_match = _SCHEME_RE.match(raw)
    if scheme_match:
        candidate = scheme_match.group(1).lower()
        if candidate in SUPPORTED_SCHEMES:
            if not raw.lower().startswith(f"{candidate}://"):
                raise URLValidationError(
                    "HTTP and HTTPS URLs must use the // separator.",
                    code="malformed_url",
                )
            return raw, False
        if candidate in DANGEROUS_SCHEMES or "://" in raw:
            raise URLValidationError(
                f"Unsupported URL scheme: {candidate}. Only http and https are allowed.",
                code="unsupported_scheme",
            )
        # Handle scheme-less host:port input such as example.com:8080/path.
        host_part = raw.split(":", 1)[0]
        if "." in host_part or host_part.lower() == "localhost" or _looks_like_ip(host_part):
            return f"https://{raw}", True
        raise URLValidationError(
            f"Unsupported URL scheme: {candidate}. Only http and https are allowed.",
            code="unsupported_scheme",
        )

    return f"https://{raw}", True


def is_private_ip(value: str) -> bool:
    """Return True for loopback, private, link-local, reserved, or metadata IPs."""
    try:
        ip = _parse_ip_alternative(value)
    except ValueError:
        return False

    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    ):
        return True

    if not ip.is_global:
        return True

    return any(ip in network for network in _EXTRA_BLOCKED_NETWORKS if ip.version == network.version)


def is_blocked_hostname(hostname: str) -> bool:
    """Best-effort hostname blocklist for future server-side fetch features.

    This deliberately does not perform DNS resolution. If URL fetching is ever
    enabled, resolve the host and validate *every* returned address with
    :func:`is_private_ip` before connecting, and pin the connection to the
    validated address to prevent DNS-rebinding SSRF.
    """

    host = hostname.strip().lower().rstrip(".")
    if not host:
        return True
    if host in BLOCKED_HOSTNAMES:
        return True
    if host == "localhost" or host.endswith(".localhost"):
        return True
    if host.endswith(".local") or host.endswith(".internal"):
        return True
    # Unified IP gate: rely on is_private_ip, which parses every numeric form
    # (dotted-decimal, decimal integer, 0x..., leading-zero octal) through the
    # same helper (_parse_ip_alternative). This makes loopback and private IP
    # literals consistent across all security checks.
    return is_private_ip(host)


def registrable_domain(hostname: str) -> str:
    """Return eTLD+1 using the offline Public Suffix List.

    Falls back to ``constants.MULTI_PART_SUFFIXES`` when the PSL cannot resolve
    a host (for example when the host itself is a public suffix or an IP).
    """

    host = hostname.strip().lower().rstrip(".")
    if not host:
        return ""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass

    try:
        resolved = psl_registrable_domain(host)
    except Exception:
        resolved = None
    if resolved:
        return resolved
    try:
        if psl_is_public_suffix(host):
            return host
    except Exception:
        pass

    labels = [label for label in host.split(".") if label]
    if len(labels) <= 1:
        return host
    if ".".join(labels[-2:]) in MULTI_PART_SUFFIXES:
        return ".".join(labels[-3:]) if len(labels) >= 3 else host
    return ".".join(labels[-2:])


def _validate_hostname(hostname: str) -> tuple[str, bool]:
    """Validate/IDNA-encode a hostname. Returns (ascii_hostname, had_unicode)."""

    if not hostname:
        raise URLValidationError("URL is missing a hostname.", code="missing_host")

    hostname = hostname.strip().rstrip(".")
    if not hostname:
        raise URLValidationError("URL is missing a hostname.", code="missing_host")
    if "%" in hostname:
        raise URLValidationError(
            "IPv6 zone identifiers are not supported.", code="malformed_host"
        )

    had_unicode = any(ord(ch) > 127 for ch in hostname)

    if _looks_like_ip(hostname):
        try:
            ip = _parse_ip_alternative(hostname)
        except ValueError as exc:
            raise URLValidationError("Invalid IP address.", code="malformed_host") from exc
        return str(ip), had_unicode

    try:
        ascii_host = hostname.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise URLValidationError(
            "Hostname contains characters that cannot be normalized.",
            code="malformed_host",
        ) from exc

    if len(ascii_host) > 253:
        raise URLValidationError("Hostname is too long.", code="malformed_host")
    if ascii_host.startswith(".") or ascii_host.endswith(".") or ".." in ascii_host:
        raise URLValidationError("Hostname has empty labels.", code="malformed_host")

    for label in ascii_host.split("."):
        if not label or len(label) > 63:
            raise URLValidationError("Hostname has an invalid label.", code="malformed_host")
        if not _LABEL_RE.match(label):
            raise URLValidationError(
                "Hostname contains unsupported characters.", code="malformed_host"
            )

    return ascii_host, had_unicode


def validate_url(raw: str | None, max_length: int = 2048) -> ValidationResult:
    """Validate and normalize a user-supplied URL without fetching it."""

    if not isinstance(raw, str):
        return ValidationResult(False, error="URL must be a string.", error_code="invalid_type")

    value = unicodedata.normalize("NFKC", raw).strip()
    if not value:
        return ValidationResult(False, error="URL is required.", error_code="empty_url")
    if len(value) > max_length:
        return ValidationResult(
            False,
            error=f"URL exceeds the maximum length of {max_length} characters.",
            error_code="url_too_long",
        )
    if any(ch.isspace() for ch in value):
        return ValidationResult(
            False,
            error="URL must not contain whitespace.",
            error_code="whitespace_in_url",
        )
    if _has_control_or_format_chars(value):
        return ValidationResult(
            False,
            error="URL contains control or invisible formatting characters.",
            error_code="control_chars",
        )

    try:
        value, scheme_inferred = _ensure_scheme(value)
    except URLValidationError as exc:
        return ValidationResult(False, error=str(exc), error_code=exc.code)

    try:
        parsed = urlsplit(value)
    except ValueError as exc:
        return ValidationResult(
            False, error=f"Malformed URL: {exc}", error_code="malformed_url"
        )

    scheme = parsed.scheme.lower()
    if scheme not in SUPPORTED_SCHEMES:
        return ValidationResult(
            False,
            error="Only http and https URLs are supported.",
            error_code="unsupported_scheme",
        )
    if not parsed.netloc:
        return ValidationResult(
            False, error="URL is missing a hostname.", error_code="missing_host"
        )

    raw_hostname = parsed.hostname
    if not raw_hostname:
        return ValidationResult(
            False, error="URL is missing a hostname.", error_code="missing_host"
        )

    try:
        hostname, had_unicode = _validate_hostname(raw_hostname)
    except URLValidationError as exc:
        return ValidationResult(False, error=str(exc), error_code=exc.code)

    try:
        port = parsed.port
    except ValueError:
        return ValidationResult(False, error="Invalid port number.", error_code="invalid_port")
    if port is not None and not (1 <= port <= 65535):
        return ValidationResult(False, error="Invalid port number.", error_code="invalid_port")

    had_userinfo = parsed.username is not None or parsed.password is not None
    had_fragment = bool(parsed.fragment)
    path = parsed.path or "/"
    query = parsed.query

    is_ip = _looks_like_ip(hostname)
    is_private = is_blocked_hostname(hostname)

    host_for_url = f"[{hostname}]" if ":" in hostname else hostname
    if port is not None and port not in (80, 443):
        host_for_url = f"{host_for_url}:{port}"

    normalized = urlunsplit((scheme, host_for_url, path, query, ""))

    tld = "" if is_ip else hostname.rsplit(".", 1)[-1]
    domain = registrable_domain(hostname)

    return ValidationResult(
        True,
        url=NormalizedURL(
            original=raw,
            url=normalized,
            scheme=scheme,
            hostname=hostname,
            port=port,
            path=path,
            query=query,
            had_userinfo=had_userinfo,
            had_fragment=had_fragment,
            had_unicode_host=had_unicode,
            scheme_inferred=scheme_inferred,
            is_ip=is_ip,
            is_private=is_private,
            tld=tld,
            registrable_domain=domain,
        ),
    )


def normalize_url(raw: str, max_length: int = 2048) -> NormalizedURL:
    """Normalize a URL or raise :class:`URLValidationError`."""

    result = validate_url(raw, max_length=max_length)
    if not result.valid or result.url is None:
        raise URLValidationError(
            result.error or "Invalid URL.", code=result.error_code or "invalid_url"
        )
    return result.url


def redact_url_for_storage(url: str) -> str:
    """Remove credentials, fragments, and query values before persisting a URL.

    Query parameter names are kept for context, but all values are replaced
    with ``***``. Parameters with sensitive names are dropped entirely.
    """

    try:
        parsed = urlsplit(url)
    except ValueError:
        return sanitize_text(url, max_length=512)

    host = parsed.hostname or ""
    host_for_url = f"[{host}]" if ":" in host else host
    try:
        if parsed.port is not None and parsed.port not in (80, 443):
            host_for_url = f"{host_for_url}:{parsed.port}"
    except ValueError:
        pass

    redacted_pairs: list[str] = []
    for key, _value in parse_qsl(parsed.query, keep_blank_values=True):
        safe_key = sanitize_text(key, max_length=64)
        if not safe_key:
            continue
        if safe_key.lower() in SENSITIVE_QUERY_KEYS:
            continue
        redacted_pairs.append(f"{safe_key}=***")

    query = "&".join(redacted_pairs)
    path = sanitize_text(parsed.path or "/", max_length=1024)
    return urlunsplit((parsed.scheme, host_for_url, path, query, ""))


def sanitize_text(value: str, max_length: int = 2048) -> str:
    """Strip control/format characters and truncate untrusted display text."""

    if not isinstance(value, str):
        return ""
    cleaned = "".join(
        ch for ch in value if not unicodedata.category(ch).startswith("C")
    )
    return cleaned[:max_length]


def sanitize_html(value: str, max_length: int = 2048) -> str:
    """Escape untrusted text before inserting it into an HTML template."""

    return html.escape(sanitize_text(value, max_length=max_length), quote=True)


def url_has_explicit_http(parsed: NormalizedURL) -> bool:
    """True when the user explicitly supplied an http:// URL."""

    return parsed.scheme == "http" and not parsed.scheme_inferred
