"""Application configuration.

All secrets are read from environment variables (or a local ``.env`` file).
Nothing in this module contains real credentials.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[1]
load_dotenv(PROJECT_ROOT / ".env", override=False)

_TRUE_VALUES = {"1", "true", "yes", "on", "y"}
_FALSE_VALUES = {"0", "false", "no", "off", "n"}


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    value = raw.strip().lower()
    if value in _TRUE_VALUES:
        return True
    if value in _FALSE_VALUES:
        return False
    return default


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        return default


def _env_str(name: str, default: str = "") -> str:
    return os.getenv(name, default).strip()


def _env_path(name: str, default: str) -> Path:
    raw = _env_str(name, default)
    path = Path(raw)
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    return path


def _resolve_database_url(raw: str) -> str:
    """Resolve relative SQLite paths against the project root."""
    raw = raw.strip()
    if not raw:
        raw = "sqlite:///data/linkguard.db"
    if raw.startswith("sqlite:///") and not raw.startswith("sqlite:////"):
        path_part = raw[len("sqlite:///") :]
        if path_part == ":memory:" or re.match(r"^[A-Za-z]:[\\/]", path_part):
            return raw
        path = Path(path_part)
        if not path.is_absolute():
            path = PROJECT_ROOT / path
        return f"sqlite:///{path.as_posix()}"
    return raw


def _default_database_url() -> str:
    return _resolve_database_url(
        os.getenv("LINKGUARD_DATABASE_URL", "sqlite:///data/linkguard.db")
    )


def _cors_origins(env: str) -> tuple[str, ...]:
    raw = os.getenv("LINKGUARD_CORS_ORIGINS")
    if raw is None or not raw.strip():
        if env == "production":
            return ()
        return (
            "http://localhost:8501",
            "http://127.0.0.1:8501",
        )
    return tuple(part.strip() for part in raw.split(",") if part.strip())


@dataclass(frozen=True)
class Settings:
    """Runtime configuration for LinkGuard."""

    app_name: str = "LinkGuard"
    version: str = "1.0.0"
    env: str = field(default_factory=lambda: _env_str("LINKGUARD_ENV", "development"))

    database_url: str = field(default_factory=_default_database_url)
    database_echo: bool = field(
        default_factory=lambda: _env_bool("LINKGUARD_DATABASE_ECHO", False)
    )

    model_path: Path = field(
        default_factory=lambda: _env_path(
            "LINKGUARD_MODEL_PATH", "models/linkguard_url_rf.joblib"
        )
    )
    metrics_path: Path = field(
        default_factory=lambda: _env_path(
            "LINKGUARD_METRICS_PATH", "models/metrics.json"
        )
    )
    model_probability_threshold: float = field(
        default_factory=lambda: _env_float("LINKGUARD_MODEL_THRESHOLD", 0.5)
    )

    api_key: str | None = field(
        default_factory=lambda: _env_str("LINKGUARD_API_KEY") or None
    )
    cors_origins: tuple[str, ...] = field(
        default_factory=lambda: _cors_origins(
            _env_str("LINKGUARD_ENV", "development")
        )
    )
    api_url: str = field(
        default_factory=lambda: _env_str(
            "LINKGUARD_API_URL", "http://127.0.0.1:8000"
        ).rstrip("/")
    )

    threat_intel_enabled: bool = field(
        default_factory=lambda: _env_bool("LINKGUARD_THREAT_INTEL_ENABLED", True)
    )
    google_safe_browsing_api_key: str | None = field(
        default_factory=lambda: _env_str("GOOGLE_SAFE_BROWSING_API_KEY") or None
    )
    enable_urlhaus: bool = field(
        default_factory=lambda: _env_bool("LINKGUARD_ENABLE_URLHAUS", False)
    )
    ti_send_query: bool = field(
        default_factory=lambda: _env_bool("LINKGUARD_TI_SEND_QUERY", False)
    )
    ti_timeout_seconds: float = field(
        default_factory=lambda: _env_float("LINKGUARD_TI_TIMEOUT_SECONDS", 8.0)
    )

    max_url_length: int = field(
        default_factory=lambda: _env_int("LINKGUARD_MAX_URL_LENGTH", 2048)
    )
    rate_limit_per_minute: int = field(
        default_factory=lambda: _env_int("LINKGUARD_RATE_LIMIT_PER_MINUTE", 60)
    )
    log_level: str = field(
        default_factory=lambda: _env_str("LINKGUARD_LOG_LEVEL", "INFO").upper()
    )
    log_file: Path = field(
        default_factory=lambda: _env_path(
            "LINKGUARD_LOG_FILE", "logs/linkguard.log"
        )
    )
    ui_allow_local_fallback: bool = field(
        default_factory=lambda: _env_bool(
            "LINKGUARD_UI_ALLOW_LOCAL_FALLBACK",
            _env_str("LINKGUARD_ENV", "development") != "production",
        )
    )

    @property
    def is_production(self) -> bool:
        return self.env.strip().lower() == "production"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide settings instance."""

    return Settings()


def reset_settings_cache() -> None:
    """Clear the cached settings (used by tests)."""

    get_settings.cache_clear()
