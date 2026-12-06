"""Database engine and scan-history repository."""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Sequence

from sqlalchemy import create_engine, func, select
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.constants import CLASSIFICATION_LABELS, RISK_BOUNDARIES
from app.core.url_validator import redact_url_for_storage
from app.db.models import Base, ScanRecord
from app.logging_config import get_logger

logger = get_logger("database")

RISK_LEVELS = [level for _upper, level in RISK_BOUNDARIES]


def _sqlite_parent(url: str) -> Path | None:
    try:
        parsed = make_url(url)
    except Exception:
        return None
    if parsed.get_backend_name() != "sqlite" or not parsed.database:
        return None
    if parsed.database in (":memory:", ""):
        return None
    path = Path(parsed.database)
    return path.parent if path.parent else None


class Database:
    """Small repository wrapper that works with SQLite and MySQL."""

    def __init__(self, database_url: str, echo: bool = False) -> None:
        self.database_url = database_url
        parsed = make_url(database_url)
        connect_args: dict[str, Any] = {}
        engine_kwargs: dict[str, Any] = {
            "echo": echo,
            "future": True,
            "pool_pre_ping": True,
        }
        if parsed.get_backend_name() == "sqlite":
            connect_args["check_same_thread"] = False
            if parsed.database in (":memory:",):
                engine_kwargs["poolclass"] = StaticPool
        self.engine: Engine = create_engine(
            database_url, connect_args=connect_args, **engine_kwargs
        )
        self._session_factory = sessionmaker(
            bind=self.engine, expire_on_commit=False, class_=Session
        )

    def init(self) -> None:
        parent = _sqlite_parent(self.database_url)
        if parent is not None:
            parent.mkdir(parents=True, exist_ok=True)
        Base.metadata.create_all(self.engine)
        logger.info("Database initialized (%s)", self.engine.dialect.name)

    @contextmanager
    def session(self) -> Iterator[Session]:
        session = self._session_factory()
        try:
            yield session
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def dispose(self) -> None:
        self.engine.dispose()

    def save_scan(self, result: dict[str, Any]) -> ScanRecord:
        """Persist a scan result using only redacted URL data."""

        stored_url = result.get("stored_url") or redact_url_for_storage(
            result.get("normalized_url") or result.get("submitted_url") or ""
        )
        model = result.get("model") or {}
        threat_intel = result.get("threat_intel") or {}

        record = ScanRecord(
            id=str(result["scan_id"]),
            submitted_url=stored_url,
            normalized_url=stored_url,
            stored_url=stored_url,
            classification=str(result["classification"]),
            risk_score=int(result["risk_score"]),
            risk_level=str(result["risk_level"]),
            reasons=list(result.get("reasons") or []),
            recommendations=list(result.get("recommendations") or []),
            model_available=bool(model.get("available")),
            model_probability=(
                float(model["phishing_probability"])
                if model.get("phishing_probability") is not None
                else None
            ),
            model_version=model.get("version"),
            threat_intel_status=dict(threat_intel),
            threat_intel_malicious=(
                bool(threat_intel["malicious"])
                if threat_intel.get("malicious") is not None
                else None
            ),
        )
        with self.session() as session:
            session.add(record)
            session.commit()
            session.refresh(record)
            return record

    def list_scans(
        self,
        limit: int = 50,
        offset: int = 0,
        classification: str | None = None,
        search: str | None = None,
    ) -> tuple[list[ScanRecord], int]:
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))

        conditions = []
        if classification:
            normalized_classification = classification.strip().lower()
            if normalized_classification in CLASSIFICATION_LABELS:
                conditions.append(
                    ScanRecord.classification == normalized_classification
                )
        if search:
            term = search.strip()[:200]
            if term:
                pattern = f"%{term}%"
                conditions.append(ScanRecord.stored_url.ilike(pattern))

        with self.session() as session:
            count_statement = select(func.count()).select_from(ScanRecord)
            statement = select(ScanRecord)
            if conditions:
                count_statement = count_statement.where(*conditions)
                statement = statement.where(*conditions)

            total = int(session.execute(count_statement).scalar_one())
            statement = (
                statement.order_by(ScanRecord.created_at.desc())
                .limit(limit)
                .offset(offset)
            )
            records = list(session.execute(statement).scalars().all())
            return records, total

    def get_stats(self) -> dict[str, Any]:
        with self.session() as session:
            total = int(
                session.execute(select(func.count()).select_from(ScanRecord)).scalar_one()
            )

            classification_rows = session.execute(
                select(ScanRecord.classification, func.count())
                .group_by(ScanRecord.classification)
            ).all()
            by_classification = {
                "legitimate": 0,
                "suspicious": 0,
                "phishing": 0,
            }
            for label, count in classification_rows:
                if label in by_classification:
                    by_classification[label] = int(count)

            risk_rows = session.execute(
                select(ScanRecord.risk_level, func.count())
                .group_by(ScanRecord.risk_level)
            ).all()
            risk_distribution = {level: 0 for level in RISK_LEVELS}
            for level, count in risk_rows:
                if level in risk_distribution:
                    risk_distribution[level] = int(count)

            average_risk = session.execute(
                select(func.avg(ScanRecord.risk_score))
            ).scalar_one()

            recent = list(
                session.execute(
                    select(ScanRecord)
                    .order_by(ScanRecord.created_at.desc())
                    .limit(10)
                )
                .scalars()
                .all()
            )

            return {
                "total_scans": total,
                "by_classification": by_classification,
                "risk_distribution": risk_distribution,
                "average_risk_score": (
                    round(float(average_risk), 2) if average_risk is not None else None
                ),
                "recent": [record.to_dict() for record in recent],
            }

    def count(self) -> int:
        with self.session() as session:
            return int(
                session.execute(select(func.count()).select_from(ScanRecord)).scalar_one()
            )

    def delete_scan(self, scan_id: str) -> bool:
        with self.session() as session:
            record = session.get(ScanRecord, scan_id)
            if record is None:
                return False
            session.delete(record)
            session.commit()
            return True

    def all_urls(self) -> Sequence[str]:
        """Debug/testing helper returning redacted URLs only."""

        with self.session() as session:
            return list(
                session.execute(select(ScanRecord.stored_url)).scalars().all()
            )
