from __future__ import annotations

from app.db.database import Database


def _scan_result(scan_id: str = "a" * 32) -> dict:
    return {
        "scan_id": scan_id,
        "classification": "phishing",
        "risk_score": 88,
        "risk_level": "CRITICAL",
        "stored_url": "https://example.com/login?q=***",
        "reasons": [
            {
                "category": "model",
                "severity": "high",
                "points": 68,
                "message": "High model probability.",
            }
        ],
        "recommendations": ["Do not enter credentials."],
        "model": {
            "available": True,
            "phishing_probability": 0.91,
            "version": "test-v1",
        },
        "threat_intel": {
            "connected": False,
            "queried": False,
            "malicious": None,
            "status": "not_configured",
            "providers": [],
            "error": None,
            "checked_at": "2026-01-01T00:00:00+00:00",
        },
    }


def test_save_list_and_stats() -> None:
    database = Database("sqlite:///:memory:")
    database.init()

    record = database.save_scan(_scan_result())
    records, total = database.list_scans()

    assert total == 1
    assert len(records) == 1
    assert records[0].id == record.id
    assert records[0].classification == "phishing"
    assert records[0].model_probability == 0.91
    assert records[0].to_dict()["url"] == "https://example.com/login?q=***"

    stats = database.get_stats()
    assert stats["total_scans"] == 1
    assert stats["by_classification"]["phishing"] == 1
    assert stats["risk_distribution"]["CRITICAL"] == 1
    assert stats["average_risk_score"] == 88.0

    database.dispose()


def test_save_scan_redacts_when_stored_url_is_missing() -> None:
    database = Database("sqlite:///:memory:")
    database.init()

    result = _scan_result("b" * 32)
    result.pop("stored_url")
    result["normalized_url"] = (
        "https://example.com/login?token=secret&user=bob&q=hello"
    )
    record = database.save_scan(result)

    assert "secret" not in record.stored_url
    assert "bob" not in record.stored_url
    assert "hello" not in record.stored_url
    assert "q=***" in record.stored_url

    database.dispose()


def test_history_filters_and_delete() -> None:
    database = Database("sqlite:///:memory:")
    database.init()
    database.save_scan(_scan_result("c" * 32))

    filtered, total = database.list_scans(classification="phishing")
    assert total == 1
    assert len(filtered) == 1

    searched, searched_total = database.list_scans(search="example.com")
    assert searched_total == 1
    assert len(searched) == 1

    assert database.delete_scan("c" * 32) is True
    assert database.delete_scan("c" * 32) is False
    assert database.count() == 0

    database.dispose()
