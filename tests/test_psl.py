from __future__ import annotations

import pytest

from app.core import url_validator
from app.core.psl import (
    is_public_suffix,
    load_psl,
    public_suffix,
    registrable_domain,
    snapshot_info,
)
from app.core.url_validator import registrable_domain as validated_domain


def test_snapshot_has_provenance_and_private_suffixes() -> None:
    info = snapshot_info()

    assert info["version"] != "unknown"
    assert info["commit"] != "unknown"
    assert info["rule_count"] > 1000
    assert is_public_suffix("web.app")
    assert is_public_suffix("firebaseapp.com")
    assert is_public_suffix("duckdns.org")


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("www.gnb.nsw.gov.au", "nsw.gov.au"),
        ("nsw.gov.au", "nsw.gov.au"),
        ("gov.au", "gov.au"),
        ("www.iith.ac.in", "iith.ac.in"),
        ("iith.ac.in", "iith.ac.in"),
        ("www.university.edu.au", "university.edu.au"),
        ("nsw.edu.au", "nsw.edu.au"),
        ("www.kiu.ac.jp", "kiu.ac.jp"),
        ("www.royalsociety.org.nz", "royalsociety.org.nz"),
    ],
)
def test_icann_suffixes(host: str, expected: str) -> None:
    assert validated_domain(host) == expected


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("project.web.app", "project.web.app"),
        ("web.app", "web.app"),
        ("my-project.firebaseapp.com", "my-project.firebaseapp.com"),
        ("firebaseapp.com", "firebaseapp.com"),
        ("myhost.duckdns.org", "myhost.duckdns.org"),
        ("duckdns.org", "duckdns.org"),
    ],
)
def test_private_suffixes(host: str, expected: str) -> None:
    assert validated_domain(host) == expected


def test_wildcard_and_exception_rules() -> None:
    assert public_suffix("foo.ck") == "foo.ck"
    assert public_suffix("bar.foo.ck") == "foo.ck"
    assert registrable_domain("bar.foo.ck") == "bar.foo.ck"

    assert public_suffix("www.ck") == "ck"
    assert registrable_domain("www.ck") == "www.ck"
    assert registrable_domain("a.www.ck") == "www.ck"


def test_idna_hosts_are_normalized() -> None:
    assert validated_domain("www.bücher.de") == "xn--bcher-kva.de"
    assert validated_domain("xn--bcher-kva.de") == "xn--bcher-kva.de"
    assert validated_domain("www。bücher。de") == "xn--bcher-kva.de"


def test_ip_hosts_are_not_resolved() -> None:
    assert public_suffix("192.0.2.1") is None
    assert registrable_domain("192.0.2.1") is None
    assert validated_domain("192.0.2.1") == "192.0.2.1"


def test_registrable_domain_specimens() -> None:
    # eTLD+1 = the registrable part of the host (public suffix + one label).
    assert validated_domain("example.com") == "example.com"
    assert validated_domain("app.example.com") == "example.com"
    assert validated_domain("example.co.uk") == "example.co.uk"
    assert validated_domain("app.example.co.uk") == "example.co.uk"


def test_results_are_cached() -> None:
    load_psl.cache_clear()
    public_suffix.cache_clear()
    registrable_domain.cache_clear()
    registrable_domain("www.example.com")
    registrable_domain("www.example.com")

    assert registrable_domain.cache_info().hits >= 1
    assert load_psl.cache_info().misses == 1


def test_multi_part_fallback_is_retained(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(url_validator, "psl_registrable_domain", lambda host: None)

    assert validated_domain("a.b.example.co.id") == "example.co.id"
    assert validated_domain("example.co.uk") == "example.co.uk"
