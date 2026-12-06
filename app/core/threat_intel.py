"""Optional external threat-intelligence integrations.

The application works without any API keys. When a provider is configured,
LinkGuard sends a *redacted* form of the URL by default (query string removed)
and clearly reports whether a lookup actually happened.

Data sharing: enabling Google Safe Browsing or URLhaus sends the URL (or its
scheme/host/path when ``LINKGUARD_TI_SEND_QUERY=false``) to that provider.
This is documented in README.md and the Streamlit About page.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import requests

from app.config import Settings
from app.logging_config import get_logger

logger = get_logger("threat_intel")

GOOGLE_SAFE_BROWSING_ENDPOINT = (
    "https://safebrowsing.googleapis.com/v4/threatMatches:find"
)
URLHAUS_ENDPOINT = "https://urlhaus-api.abuse.ch/v1/url/"
MAX_RESPONSE_BYTES = 1_000_000
USER_AGENT = "LinkGuard/1.0 (+defensive URL reputation lookup)"


@dataclass(frozen=True)
class ProviderCheck:
    provider: str
    status: str  # malicious | clean | error
    matches: tuple[dict[str, Any], ...] = ()
    error: str | None = None


@dataclass(frozen=True)
class ThreatIntelResult:
    connected: bool
    queried: bool
    malicious: bool | None
    providers: tuple[str, ...] = ()
    matches: tuple[dict[str, Any], ...] = ()
    errors: tuple[str, ...] = ()
    disabled_by_request: bool = False
    checked_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    @property
    def status(self) -> str:
        if not self.connected:
            return "not_configured"
        if self.disabled_by_request:
            return "disabled"
        if not self.queried:
            return "not_queried"
        if self.malicious:
            return "malicious"
        if self.errors and self.malicious is None:
            return "error"
        return "clean"

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "connected": self.connected,
            "queried": self.queried,
            "malicious": self.malicious,
            "status": self.status,
            "providers": list(self.providers),
            "matches": [dict(match) for match in self.matches],
            "errors": list(self.errors),
            "disabled_by_request": self.disabled_by_request,
            "checked_at": self.checked_at,
        }

    def to_db_dict(self) -> dict[str, Any]:
        return {
            "connected": self.connected,
            "queried": self.queried,
            "malicious": self.malicious,
            "status": self.status,
            "providers": list(self.providers),
            "error": self.errors[0] if self.errors else None,
            "checked_at": self.checked_at,
        }


def _strip_query(url: str) -> str:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return url
    host = parsed.hostname or ""
    host_for_url = f"[{host}]" if ":" in host else host
    try:
        if parsed.port is not None and parsed.port not in (80, 443):
            host_for_url = f"{host_for_url}:{parsed.port}"
    except ValueError:
        pass
    return urlunsplit((parsed.scheme, host_for_url, parsed.path or "/", "", ""))


def _safe_error(provider: str, status_code: int | None = None) -> str:
    if status_code is not None:
        if status_code == 429:
            return f"{provider} rate limit reached (HTTP 429)."
        if status_code in (401, 403):
            return f"{provider} rejected the credentials (HTTP {status_code})."
        if status_code >= 500:
            return f"{provider} is temporarily unavailable (HTTP {status_code})."
        return f"{provider} returned HTTP {status_code}."
    return f"{provider} lookup failed (network or parsing error)."


def _sanitize_error(value: str, secret: str | None = None) -> str:
    text = "".join(ch for ch in value if ch.isprintable())[:300]
    if secret:
        text = text.replace(secret, "***")
    return text


class URLReputationProvider(ABC):
    """Interface for optional URL reputation providers."""

    name: str

    @abstractmethod
    def check(self, url: str) -> ProviderCheck:
        """Return a reputation check for a normalized URL."""


class GoogleSafeBrowsingProvider(URLReputationProvider):
    name = "google_safe_browsing"

    def __init__(self, api_key: str, timeout: float = 8.0, send_query: bool = False) -> None:
        self._api_key = api_key
        self._timeout = timeout
        self._send_query = send_query

    def _lookup_url(self, url: str) -> str:
        return url if self._send_query else _strip_query(url)

    def check(self, url: str) -> ProviderCheck:
        payload = {
            "client": {
                "clientId": "linkguard",
                "clientVersion": "1.0.0",
            },
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION",
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": self._lookup_url(url)}],
            },
        }
        try:
            response = requests.post(
                GOOGLE_SAFE_BROWSING_ENDPOINT,
                params={"key": self._api_key},
                json=payload,
                timeout=self._timeout,
                headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
            )
        except requests.RequestException as exc:
            logger.warning("Safe Browsing request failed: %s", type(exc).__name__)
            return ProviderCheck(
                self.name,
                "error",
                error=_sanitize_error(_safe_error(self.name), self._api_key),
            )

        if len(response.content or b"") > MAX_RESPONSE_BYTES:
            return ProviderCheck(
                self.name, "error", error=f"{self.name} response was too large."
            )

        if response.status_code == 204:
            return ProviderCheck(self.name, "clean")
        if response.status_code != 200:
            return ProviderCheck(
                self.name,
                "error",
                error=_sanitize_error(
                    _safe_error(self.name, response.status_code), self._api_key
                ),
            )
        if not (response.text or "").strip():
            return ProviderCheck(self.name, "clean")

        try:
            data = response.json() or {}
        except ValueError:
            return ProviderCheck(
                self.name, "error", error=f"{self.name} returned invalid JSON."
            )

        raw_matches = data.get("matches") or []
        matches: list[dict[str, Any]] = []
        for match in raw_matches:
            if not isinstance(match, dict):
                continue
            threat_type = str(match.get("threatType") or "UNKNOWN")
            platform_type = str(match.get("platformType") or "ANY_PLATFORM")
            matches.append(
                {
                    "provider": self.name,
                    "threat_type": threat_type,
                    "platform_type": platform_type,
                }
            )

        if matches:
            logger.info("Safe Browsing reported a match.")
            return ProviderCheck(self.name, "malicious", matches=tuple(matches))
        return ProviderCheck(self.name, "clean")


class URLhausProvider(URLReputationProvider):
    name = "urlhaus"

    def __init__(self, timeout: float = 8.0, send_query: bool = False) -> None:
        self._timeout = timeout
        self._send_query = send_query

    def _lookup_url(self, url: str) -> str:
        return url if self._send_query else _strip_query(url)

    def check(self, url: str) -> ProviderCheck:
        try:
            response = requests.post(
                URLHAUS_ENDPOINT,
                data={"url": self._lookup_url(url)},
                timeout=self._timeout,
                headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
            )
        except requests.RequestException as exc:
            logger.warning("URLhaus request failed: %s", type(exc).__name__)
            return ProviderCheck(
                self.name, "error", error=_safe_error(self.name)
            )

        if len(response.content or b"") > MAX_RESPONSE_BYTES:
            return ProviderCheck(
                self.name, "error", error=f"{self.name} response was too large."
            )
        if response.status_code != 200:
            return ProviderCheck(
                self.name,
                "error",
                error=_safe_error(self.name, response.status_code),
            )

        try:
            data = response.json() or {}
        except ValueError:
            return ProviderCheck(
                self.name, "error", error=f"{self.name} returned invalid JSON."
            )

        query_status = str(data.get("query_status") or "").lower()
        if query_status == "no_results":
            return ProviderCheck(self.name, "clean")
        if query_status == "ok":
            matches = (
                {
                    "provider": self.name,
                    "threat_type": str(data.get("threat") or "malware_url"),
                    "url_status": str(data.get("url_status") or "unknown"),
                    "tags": data.get("tags") or [],
                },
            )
            logger.info("URLhaus reported a match.")
            return ProviderCheck(self.name, "malicious", matches=matches)
        return ProviderCheck(
            self.name,
            "error",
            error=_sanitize_error(
                f"{self.name} returned status: {query_status or 'unknown'}"
            ),
        )


class ThreatIntelManager:
    """Aggregate optional reputation providers without ever faking results."""

    def __init__(
        self,
        providers: list[URLReputationProvider] | None = None,
        enabled: bool = True,
        send_query: bool = False,
    ) -> None:
        self._providers = providers or []
        self._enabled = enabled
        self._send_query = send_query

    @classmethod
    def from_settings(cls, settings: Settings) -> "ThreatIntelManager":
        providers: list[URLReputationProvider] = []
        if settings.google_safe_browsing_api_key:
            providers.append(
                GoogleSafeBrowsingProvider(
                    api_key=settings.google_safe_browsing_api_key,
                    timeout=settings.ti_timeout_seconds,
                    send_query=settings.ti_send_query,
                )
            )
        if settings.enable_urlhaus:
            providers.append(
                URLhausProvider(
                    timeout=settings.ti_timeout_seconds,
                    send_query=settings.ti_send_query,
                )
            )
        return cls(
            providers=providers,
            enabled=settings.threat_intel_enabled,
            send_query=settings.ti_send_query,
        )

    @property
    def connected(self) -> bool:
        return bool(self._providers)

    @property
    def provider_names(self) -> tuple[str, ...]:
        return tuple(provider.name for provider in self._providers)

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def send_query(self) -> bool:
        return self._send_query

    def check(self, url: str, use_threat_intel: bool = True) -> ThreatIntelResult:
        connected = self.connected
        if not use_threat_intel or not self._enabled:
            return ThreatIntelResult(
                connected=connected,
                queried=False,
                malicious=None,
                providers=self.provider_names,
                disabled_by_request=True,
            )
        if not connected:
            return ThreatIntelResult(
                connected=False,
                queried=False,
                malicious=None,
                providers=(),
            )

        matches: list[dict[str, Any]] = []
        errors: list[str] = []
        queried = False
        any_clean = False

        for provider in self._providers:
            queried = True
            try:
                result = provider.check(url)
            except Exception as exc:  # defensive: providers must not crash scans
                logger.warning(
                    "Threat-intelligence provider %s failed: %s",
                    provider.name,
                    type(exc).__name__,
                )
                errors.append(f"{provider.name} lookup failed unexpectedly.")
                continue

            if result.status == "malicious":
                matches.extend(result.matches)
                logger.info("Threat intelligence match from %s", provider.name)
                break
            if result.status == "clean":
                any_clean = True
            else:
                if result.error:
                    errors.append(result.error)
                logger.info("Threat intelligence provider %s returned an error.", provider.name)

        malicious: bool | None
        if matches:
            malicious = True
        elif any_clean:
            malicious = False
        else:
            malicious = None

        return ThreatIntelResult(
            connected=True,
            queried=queried,
            malicious=malicious,
            providers=self.provider_names,
            matches=tuple(matches),
            errors=tuple(errors),
        )
