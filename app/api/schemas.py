"""Pydantic request/response schemas for the LinkGuard API."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class AnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(
        ...,
        min_length=4,
        max_length=4096,
        description="URL to analyze. It is never fetched or opened.",
        examples=["https://example.com/login"],
    )
    use_threat_intel: bool = Field(
        default=True,
        description="Query configured external reputation providers (optional).",
    )
    save_history: bool = Field(
        default=True,
        description=(
            "Store the redacted scan in the shared history. Clients that scan "
            "automatically (e.g. a browser extension) should send false."
        ),
    )


class ReasonResponse(BaseModel):
    category: str
    severity: str
    points: int
    message: str


class ModelInfoResponse(BaseModel):
    available: bool
    version: str | None = None
    trained_at: str | None = None
    phishing_probability: float | None = None
    prediction: str | None = None
    threshold: float
    error: str | None = None


class ThreatIntelResponse(BaseModel):
    connected: bool
    queried: bool
    malicious: bool | None = None
    status: str
    providers: list[str] = Field(default_factory=list)
    matches: list[dict[str, Any]] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    disabled_by_request: bool = False
    checked_at: str


class AnalyzeResponse(BaseModel):
    scan_id: str
    submitted_url: str
    normalized_url: str
    stored_url: str
    classification: str
    risk_score: int
    risk_level: str
    reasons: list[ReasonResponse]
    recommendations: list[str]
    features: dict[str, float]
    indicators: dict[str, Any]
    model: ModelInfoResponse
    threat_intel: ThreatIntelResponse
    degraded: bool
    history_saved: bool = False
    scanned_at: str
    disclaimer: str


class HistoryItemResponse(BaseModel):
    scan_id: str
    url: str
    submitted_url: str
    normalized_url: str
    classification: str
    risk_score: int
    risk_level: str
    reasons: list[ReasonResponse] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    model_available: bool = False
    model_probability: float | None = None
    model_version: str | None = None
    threat_intel_status: dict[str, Any] = Field(default_factory=dict)
    threat_intel_malicious: bool | None = None
    created_at: str


class HistoryResponse(BaseModel):
    items: list[HistoryItemResponse]
    total: int
    limit: int
    offset: int


class StatsModelInfo(BaseModel):
    available: bool
    version: str | None = None
    trained_at: str | None = None
    threshold: float
    error: str | None = None
    metrics: dict[str, Any] = Field(default_factory=dict)
    top_features: list[dict[str, Any]] = Field(default_factory=list)
    dataset: dict[str, Any] = Field(default_factory=dict)


class StatsThreatIntel(BaseModel):
    connected: bool
    providers: list[str] = Field(default_factory=list)
    enabled: bool = True
    send_query: bool = False


class StatsDatabase(BaseModel):
    backend: str


class StatsResponse(BaseModel):
    total_scans: int
    by_classification: dict[str, int]
    risk_distribution: dict[str, int]
    average_risk_score: float | None = None
    recent: list[HistoryItemResponse] = Field(default_factory=list)
    model: StatsModelInfo
    threat_intel: StatsThreatIntel
    database: StatsDatabase


class HealthDatabase(BaseModel):
    ok: bool
    backend: str


class HealthModel(BaseModel):
    available: bool
    version: str | None = None
    error: str | None = None
    threshold: float


class HealthThreatIntel(BaseModel):
    connected: bool
    providers: list[str] = Field(default_factory=list)
    enabled: bool = True


class HealthResponse(BaseModel):
    status: str
    app: str
    version: str
    database: HealthDatabase
    model: HealthModel
    threat_intel: HealthThreatIntel
    timestamp: str


class ErrorResponse(BaseModel):
    detail: Any
