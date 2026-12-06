"""SQLAlchemy models for scan history."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import Boolean, DateTime, Float, Integer, JSON, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class ScanRecord(Base):
    __tablename__ = "scan_history"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    submitted_url: Mapped[str] = mapped_column(Text, nullable=False)
    normalized_url: Mapped[str] = mapped_column(Text, nullable=False)
    stored_url: Mapped[str] = mapped_column(Text, nullable=False)
    classification: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    reasons: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, nullable=False, default=list
    )
    recommendations: Mapped[list[str]] = mapped_column(
        JSON, nullable=False, default=list
    )
    model_available: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    model_probability: Mapped[float | None] = mapped_column(Float, nullable=True)
    model_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    threat_intel_status: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    threat_intel_malicious: Mapped[bool | None] = mapped_column(
        Boolean, nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, index=True
    )

    def to_dict(self) -> dict[str, Any]:
        created_at = self.created_at
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=timezone.utc)
        return {
            "scan_id": self.id,
            "url": self.stored_url,
            "submitted_url": self.submitted_url,
            "normalized_url": self.normalized_url,
            "classification": self.classification,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "reasons": self.reasons or [],
            "recommendations": self.recommendations or [],
            "model_available": self.model_available,
            "model_probability": self.model_probability,
            "model_version": self.model_version,
            "threat_intel_status": self.threat_intel_status or {},
            "threat_intel_malicious": self.threat_intel_malicious,
            "created_at": created_at.isoformat(),
        }
