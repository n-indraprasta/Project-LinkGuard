"""HTTP client for the FastAPI backend, with an optional local fallback."""

from __future__ import annotations

from functools import lru_cache
from typing import Any

import requests

from app.config import Settings, get_settings
from app.services import get_local_service


class APIError(Exception):
    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class APIUnavailable(APIError):
    pass


class APIClient:
    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self.base_url = self.settings.api_url.rstrip("/")
        self.timeout = 30
        self.last_transport = "api"

    @property
    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.settings.api_key:
            headers["X-API-Key"] = self.settings.api_key
        return headers

    def _request(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        try:
            response = requests.request(
                method,
                url,
                headers=self._headers,
                timeout=self.timeout,
                **kwargs,
            )
        except (requests.ConnectionError, requests.Timeout) as exc:
            raise APIUnavailable(
                "The LinkGuard API is not reachable.", status_code=None
            ) from exc
        except requests.RequestException as exc:
            raise APIUnavailable(
                "The LinkGuard API request failed.", status_code=None
            ) from exc

        if response.status_code >= 400:
            raise APIError(self._error_message(response), response.status_code)

        try:
            data = response.json()
        except ValueError as exc:
            raise APIError("The LinkGuard API returned invalid JSON.") from exc
        if not isinstance(data, dict):
            raise APIError("The LinkGuard API returned an unexpected response.")
        self.last_transport = "api"
        return data

    @staticmethod
    def _error_message(response: requests.Response) -> str:
        try:
            payload = response.json()
        except ValueError:
            return f"API request failed (HTTP {response.status_code})."

        detail = payload.get("detail") if isinstance(payload, dict) else None
        if isinstance(detail, dict):
            message = detail.get("message") or detail.get("code")
            if message:
                return str(message)
        if isinstance(detail, str):
            return detail
        if isinstance(payload, dict) and payload.get("errors"):
            first = payload["errors"][0]
            if isinstance(first, dict):
                return str(first.get("msg") or "Request validation failed.")
        if response.status_code == 401:
            return "API authentication failed. Check LINKGUARD_API_KEY."
        return f"API request failed (HTTP {response.status_code})."

    def _fallback_allowed(self) -> bool:
        return self.settings.ui_allow_local_fallback

    def health(self) -> dict[str, Any]:
        try:
            return self._request("GET", "/health")
        except APIUnavailable:
            if not self._fallback_allowed():
                raise
            self.last_transport = "local"
            return get_local_service().health()

    def analyze(self, url: str, use_threat_intel: bool = True) -> dict[str, Any]:
        try:
            return self._request(
                "POST",
                "/analyze",
                json={"url": url, "use_threat_intel": use_threat_intel},
            )
        except APIUnavailable:
            if not self._fallback_allowed():
                raise
            self.last_transport = "local"
            return get_local_service().analyze(
                url, use_threat_intel=use_threat_intel
            )

    def history(
        self,
        limit: int = 50,
        offset: int = 0,
        classification: str | None = None,
        search: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"limit": limit, "offset": offset}
        if classification:
            params["classification"] = classification
        if search:
            params["search"] = search
        try:
            return self._request("GET", "/history", params=params)
        except APIUnavailable:
            if not self._fallback_allowed():
                raise
            self.last_transport = "local"
            return get_local_service().history(
                limit=limit,
                offset=offset,
                classification=classification,
                search=search,
            )

    def stats(self) -> dict[str, Any]:
        try:
            return self._request("GET", "/stats")
        except APIUnavailable:
            if not self._fallback_allowed():
                raise
            self.last_transport = "local"
            return get_local_service().stats()


@lru_cache(maxsize=1)
def get_api_client() -> APIClient:
    return APIClient()


def reset_api_client() -> None:
    get_api_client.cache_clear()
