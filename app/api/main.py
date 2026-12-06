"""FastAPI application factory and endpoints."""

from __future__ import annotations

import secrets
import threading
import time
import uuid
from collections import deque
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.security import APIKeyHeader

from app.config import Settings, get_settings
from app.core.constants import CLASSIFICATION_LABELS
from app.core.url_validator import URLValidationError
from app.logging_config import configure_logging, get_logger
from app.api.schemas import (
    AnalyzeRequest,
    AnalyzeResponse,
    HealthResponse,
    HistoryResponse,
    StatsResponse,
)
from app.services import AnalysisService, build_service

logger = get_logger("api")


def _api_key_dependency(settings: Settings):
    header = APIKeyHeader(name="X-API-Key", auto_error=False)

    def require_api_key(api_key: str | None = Depends(header)) -> None:
        if not settings.api_key:
            return
        if api_key is None or not secrets.compare_digest(api_key, settings.api_key):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={
                    "code": "unauthorized",
                    "message": "Invalid or missing API key.",
                },
                headers={"WWW-Authenticate": "X-API-Key"},
            )

    return require_api_key


class _RateLimiter:
    """Sliding-window limiter kept in process memory (single-instance use)."""

    def __init__(self, limit: int, window_seconds: float = 60.0) -> None:
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        if self.limit <= 0:
            return True
        now = time.monotonic()
        with self._lock:
            hits = self._hits.setdefault(key, deque())
            while hits and now - hits[0] > self.window:
                hits.popleft()
            if len(hits) >= self.limit:
                return False
            hits.append(now)
            if len(self._hits) > 10_000:
                stale = [
                    k for k, q in self._hits.items() if not q or now - q[-1] > self.window
                ]
                for k in stale:
                    del self._hits[k]
            return True


def create_app(
    settings: Settings | None = None,
    service: AnalysisService | None = None,
) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings)
    service = service or build_service(settings)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        logger.info(
            "LinkGuard API starting (env=%s, db=%s)",
            settings.env,
            service.database.engine.dialect.name,
        )
        yield
        service.database.dispose()
        logger.info("LinkGuard API stopped")

    app = FastAPI(
        title="LinkGuard API",
        version="1.0.0",
        description=(
            "Defensive URL phishing analysis. Submitted URLs are never fetched, "
            "opened, or executed. Optional reputation lookups are only performed "
            "when a provider is configured."
        ),
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.service = service

    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(settings.cors_origins),
            allow_credentials=False,
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=["Content-Type", "X-API-Key"],
            expose_headers=["X-Request-ID"],
        )

    @app.middleware("http")
    async def request_logging(request: Request, call_next):
        request_id = uuid.uuid4().hex[:12]
        started = time.perf_counter()
        try:
            response = await call_next(request)
        except Exception:
            logger.exception(
                "Unhandled request error id=%s path=%s",
                request_id,
                request.url.path,
            )
            raise
        elapsed_ms = (time.perf_counter() - started) * 1000
        response.headers["X-Request-ID"] = request_id
        logger.info(
            "%s %s -> %s (%.1f ms) id=%s",
            request.method,
            request.url.path,
            response.status_code,
            elapsed_ms,
            request_id,
        )
        return response

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        errors = [
            {
                "loc": list(error.get("loc", [])),
                "msg": str(error.get("msg", "Invalid value")),
                "type": str(error.get("type", "value_error")),
            }
            for error in exc.errors()
        ]
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"detail": "Request validation failed.", "errors": errors},
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(
        _request: Request, exc: Exception
    ) -> JSONResponse:
        logger.error("Unhandled application error: %s", type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal server error."},
        )

    require_api_key = _api_key_dependency(settings)
    limiter = _RateLimiter(settings.rate_limit_per_minute)

    def enforce_rate_limit(request: Request) -> None:
        client = request.client.host if request.client else "unknown"
        if not limiter.allow(client):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail={
                    "code": "rate_limited",
                    "message": "Too many requests. Try again in a minute.",
                },
                headers={"Retry-After": "60"},
            )

    @app.get("/", tags=["meta"])
    def root() -> dict[str, Any]:
        return {
            "name": "LinkGuard API",
            "version": "1.0.0",
            "docs": "/docs",
            "health": "/health",
        }

    @app.get("/health", response_model=HealthResponse, tags=["meta"])
    def health() -> dict[str, Any]:
        return service.health()

    @app.post(
        "/analyze",
        response_model=AnalyzeResponse,
        tags=["analysis"],
        dependencies=[Depends(require_api_key), Depends(enforce_rate_limit)],
    )
    def analyze(payload: AnalyzeRequest) -> dict[str, Any]:
        try:
            return service.analyze(
                payload.url,
                use_threat_intel=payload.use_threat_intel,
                save_history=payload.save_history,
            )
        except URLValidationError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={"code": exc.code, "message": str(exc)},
            ) from exc
        except HTTPException:
            raise
        except Exception as exc:
            logger.exception("Analysis failed: %s", type(exc).__name__)
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail={
                    "code": "analysis_failed",
                    "message": "The URL could not be analyzed.",
                },
            ) from exc

    @app.get(
        "/history",
        response_model=HistoryResponse,
        tags=["history"],
        dependencies=[Depends(require_api_key)],
    )
    def history(
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        classification: str | None = Query(default=None, max_length=20),
        search: str | None = Query(default=None, max_length=200),
    ) -> dict[str, Any]:
        if classification is not None:
            normalized = classification.strip().lower()
            if normalized not in CLASSIFICATION_LABELS:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail={
                        "code": "invalid_classification",
                        "message": "classification must be legitimate, suspicious, or phishing.",
                    },
                )
            classification = normalized
        return service.history(
            limit=limit,
            offset=offset,
            classification=classification,
            search=search,
        )

    @app.get(
        "/stats",
        response_model=StatsResponse,
        tags=["dashboard"],
        dependencies=[Depends(require_api_key)],
    )
    def stats() -> dict[str, Any]:
        return service.stats()

    return app
