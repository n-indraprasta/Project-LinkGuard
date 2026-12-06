from __future__ import annotations

from app.core.threat_intel import (
    ProviderCheck,
    ThreatIntelManager,
    ThreatIntelResult,
    URLReputationProvider,
)


class FakeProvider(URLReputationProvider):
    name = "fake_provider"

    def __init__(self, result: ProviderCheck) -> None:
        self._result = result
        self.calls: list[str] = []

    def check(self, url: str) -> ProviderCheck:
        self.calls.append(url)
        return self._result


def test_no_providers_means_not_configured() -> None:
    manager = ThreatIntelManager(providers=[], enabled=True)
    result = manager.check("https://example.com")

    assert result.connected is False
    assert result.queried is False
    assert result.malicious is None
    assert result.status == "not_configured"


def test_disabled_by_request_is_reported() -> None:
    provider = FakeProvider(ProviderCheck("fake_provider", "clean"))
    manager = ThreatIntelManager(providers=[provider], enabled=True)
    result = manager.check("https://example.com", use_threat_intel=False)

    assert result.connected is True
    assert result.queried is False
    assert result.disabled_by_request is True
    assert result.status == "disabled"
    assert provider.calls == []


def test_malicious_provider_match_wins() -> None:
    malicious = FakeProvider(
        ProviderCheck(
            "fake_provider",
            "malicious",
            matches=({"provider": "fake_provider", "threat_type": "MALWARE"},),
        )
    )
    clean = FakeProvider(ProviderCheck("fake_provider", "clean"))
    manager = ThreatIntelManager(providers=[malicious, clean], enabled=True)
    result = manager.check("https://example.com")

    assert result.queried is True
    assert result.malicious is True
    assert result.status == "malicious"
    assert len(result.matches) == 1
    assert clean.calls == []


def test_clean_result_is_not_reported_as_malicious() -> None:
    provider = FakeProvider(ProviderCheck("fake_provider", "clean"))
    manager = ThreatIntelManager(providers=[provider], enabled=True)
    result = manager.check("https://example.com")

    assert result.malicious is False
    assert result.status == "clean"
    assert provider.calls == ["https://example.com"]


def test_provider_error_is_reported_without_faking_a_clean_result() -> None:
    provider = FakeProvider(
        ProviderCheck("fake_provider", "error", error="rate limited")
    )
    manager = ThreatIntelManager(providers=[provider], enabled=True)
    result = manager.check("https://example.com")

    assert result.queried is True
    assert result.malicious is None
    assert result.status == "error"
    assert result.errors == ("rate limited",)


def test_result_status_properties() -> None:
    assert (
        ThreatIntelResult(False, False, None).status == "not_configured"
    )
    assert (
        ThreatIntelResult(
            True, False, None, disabled_by_request=True
        ).status
        == "disabled"
    )
    assert ThreatIntelResult(True, False, None).status == "not_queried"
