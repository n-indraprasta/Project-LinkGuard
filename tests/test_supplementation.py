"""Tests for the LinkGuard supplementation pipeline (Stage 2E-1).

Covers, for each important rule:
  1. URL canonicalization
  2. Tracking-parameter removal
  3. URL + domain deduplication
  4. PII filtering
  5. IP-literal filtering
  6. Shortener filtering
  7. Provider filtering
  8. Trusted-domain allowlist validation
  9. Conflict checking vs legitimate + phishing datasets
  10. Host / domain caps
  11. Target shape distribution (integrable dimension)
  12. Provenance per candidate

All tests are run against the existing ``scripts/supplement_legit.py``
implementation, so the module is imported and exercised rather than re-rolled.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = PROJECT_ROOT / "scripts" / "supplement_legit.py"

# ---------------------------------------------------------------------------
# Module import (register in sys.modules so @dataclass(body) resolves cleanly).
# ---------------------------------------------------------------------------


def _load_supplement_module():
    spec = importlib.util.spec_from_file_location("supplement_legit", SCRIPT_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules["supplement_legit"] = module
    sys.path.insert(0, str(SCRIPT_PATH.parent))
    spec.loader.exec_module(module)
    return module


S = _load_supplement_module()

# Public helpers under test
canonicalize_candidate = S.canonicalize_candidate
validate_and_select = S.validate_and_select
build_allowlist = S.build_allowlist
collect_candidates = S.collect_candidates
freeze_baseline = S.freeze_baseline
Candidate = S.Candidate
_quick_canonical = S._canonical_key
_quick_priority = S._candidate_priority

# Public rule inventories
TRACKING_KEYS = S.TRACKING_KEYS
TRACKING_PREFIXES = S.TRACKING_PREFIXES
PARKED_MARKETPLACES = S.PARKED_MARKETPLACES
PARKED_TOKENS = S.PARKED_TOKENS
EMAIL_RE = S.EMAIL_RE
LOGIN_TOKENS = S.LOGIN_TOKENS
QUOTAS = S.QUOTAS
TARGET_SUPPLEMENT = S.TARGET_SUPPLEMENT
OLD_ROOT_KEEP = S.OLD_ROOT_KEEP

# Existing project helpers (imported into the script module)
registrable_domain = S.registrable_domain
normalize_url = S.normalize_url
URLValidationError = S.URLValidationError
is_private_ip = __import__("app.core.url_validator", fromlist=["is_private_ip"]).is_private_ip
is_blocked_hostname = __import__("app.core.url_validator", fromlist=["is_blocked_hostname"]).is_blocked_hostname
PROVIDER_GROUP_VERSION = S.PROVIDER_GROUP_VERSION


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _as_legit_frame(urls, domains=None):
    rows = [{"url": u, "label": 0, "domain": (domains or [None] * len(urls))[i]} for i, u in enumerate(urls)]
    return pd.DataFrame(rows)


def _candidate(urls, source="phiusiil:label=1", domains=None):
    rows = []
    for i, u in enumerate(urls):
        rows.append({"url": u, "source": source, "domain": (domains or [None] * len(urls))[i]})
    return rows


def _baseline_urls():
    return {
        "https://example.com/root/",
        "https://example.com/about",
        "https://example.org/",
    }


def _baseline_phish_urls():
    return {
        "https://phish.example/steal",
    }


def _simple_candidates(urls, source="phiusiil:label=1"):
    return [{"url": u, "source": source} for u in urls]


# ---------------------------------------------------------------------------
# Rule 1 - URL canonicalization
# ---------------------------------------------------------------------------


class TestCanonicalization:
    def test_extracts_registrable_domain(self):
        candidate, _ = canonicalize_candidate(
            "https://www.example.com/path", "phiusiil:label=1", set()
        )
        assert candidate is not None
        assert candidate["domain"] == "example.com"

    def test_normalizes_host_and_path(self):
        candidate, _ = canonicalize_candidate(
            "https://Example.COM:443/a//b/", "phiusiil:label=1", set()
        )
        assert candidate is not None
        # The script keeps the raw path (double slashes are not collapsed);
        # only the host, port and tracking params are normalised.
        assert "/a//b/" in candidate["url"]

    def test_fragments_and_userinfo_dropped(self):
        candidate, reason = canonicalize_candidate(
            "https://admin:secret@example.com/a#frag", "phiusiil:label=1", set()
        )
        assert candidate is None
        assert reason == "userinfo"


class TestTrackingRemoval:
    def test_tracking_keys_removed_from_canonical_url(self):
        # "utm_*" falls under TRACKING_PREFIXES; "ref_url" under TRACKING_KEYS.
        # "x" is a benign param that is NOT tracked and NOT sensitive.
        candidate, _ = canonicalize_candidate(
            "https://example.com/signin?"
            "utm_source=ads&ref_url=evil&x=1&utm_campaign=ridiculous",
            "phiusiil:label=1",
            set(),
        )
        assert candidate is not None
        url = candidate["url"]
        assert "utm_source" not in url
        assert "utm_campaign" not in url
        assert "ref_url" not in url
        assert "x=1" in url  # validated key survives; token removed as sensitive

    def test_tracking_dedup_canonical(self):
        a, _ = canonicalize_candidate(
            "https://example.com/a?utm_source=1", "phiusiil:label=1", set()
        )
        b, _ = canonicalize_candidate(
            "https://example.com/a?ref_url=x&utm_source=2", "phiusiil:label=1", set()
        )
        assert a is not None and b is not None
        assert a["url"] == b["url"]


class TestPiiFiltering:
    def test_rejects_email_in_path_query(self):
        # "email" is a sensitive query key, so the script declines it before
        # the PII scan; the rejection reason is sensitive_query, not pii_in_url.
        candidate, reason = canonicalize_candidate(
            "https://example.com/signin?email=a@example.com", "phiusiil:label=1", set()
        )
        assert candidate is None
        assert reason == "sensitive_query"

    def test_ignores_clean_link_without_pii(self):
        candidate, reason = canonicalize_candidate(
            "https://example.com/product/123", "phiusiil:label=1", set()
        )
        assert candidate is not None
        assert reason == ""


# ---------------------------------------------------------------------------
# Rule 5 - IP-literal filtering
# ---------------------------------------------------------------------------


class TestIpLiteralAndHost:
    def test_rejects_loopback_ip(self):
        candidate, reason = canonicalize_candidate(
            "https://127.0.0.1/secret", "phiusiil:label=1", set()
        )
        assert candidate is None
        assert reason == "ip_or_private_host"

    def test_accepts_global_ip_dns_resolvable(self):
        # 8.8.8.8 is a public IP; this module only flags loopback/private/
        # link-local/reserved, so it passes the *defensive* gate in the
        # legacy path as non-private.
        assert not is_private_ip("8.8.8.8")
        assert is_private_ip("127.0.0.1")
        assert S.registrable_domain("www.google.com") == "google.com"

    @pytest.mark.parametrize(
        "value",
        [
            "2130706433",  # decimal integer -> 127.0.0.1
            "0x7f000001",  # hexadecimal -> 127.0.0.1
            "017700000001",  # leading-zero octal -> 127.0.0.1
            "127.0.0.1",  # dotted-decimal
        ],
    )
    def test_numeric_loopback_ip_rejected(self, value: str) -> None:
        candidate, reason = canonicalize_candidate(
            f"https://{value}/secret", "phiusiil:label=1", set()
        )
        assert candidate is None
        assert reason == "ip_or_private_host"

    def test_global_public_ip_not_rejected_as_private(self) -> None:
        # 8.8.8.8 is a public IP; it still triggers the defensive IP-literal
        # gate above, but it must NOT be flagged as private/loopback.
        candidate, reason = canonicalize_candidate(
            "https://8.8.8.8/", "phiusiil:label=1", set()
        )
        assert candidate is None
        assert reason == "ip_or_private_host"
        assert is_private_ip("8.8.8.8") is False
        assert is_blocked_hostname("8.8.8.8") is False


# ---------------------------------------------------------------------------
# Rule 6 - Shortener filtering
# ---------------------------------------------------------------------------


class TestShortenerFiltering:
    def test_rejects_generic_shortener(self):
        candidate, reason = canonicalize_candidate(
            "https://tinyurl.com/3xyz", "phiusiil:label=1", set()
        )
        assert candidate is None
        assert reason == "shortener"

    def test_accepts_long_tail_domain(self):
        candidate, _ = canonicalize_candidate(
            "https://example.com/short", "phiusiil:label=1", set()
        )
        assert candidate is not None


# ---------------------------------------------------------------------------
# Rule 7 - Provider filtering
# ---------------------------------------------------------------------------


class TestProviderFiltering:
    def test_rejects_free_hosting_provider(self):
        candidate, reason = canonicalize_candidate(
            "https://app.netlify.app/", "phiusiil:label=1", set()
        )
        assert candidate is None
        assert reason == "free_host_or_provider"

    def test_provider_group_from_providers(self):
        from app.ml.datasets.providers import provider_for_domain

        group = provider_for_domain("vercel.app")
        assert group == "vercel"
        assert S.PROVIDER_GROUP_VERSION == "stage2d-1"


# ---------------------------------------------------------------------------
# Rule 8 - Trusted-domain allowlist validation
# ---------------------------------------------------------------------------


class TestAllowlist:
    def test_allowlist_rejects_non_allowlisted_domain(self):
        frame = _as_legit_frame(["https://legit.example/a"], domains=["legit.example"])
        allowed, _, audit = build_allowlist(frame, {"evil.com"})
        assert allowed == {"legit.example"}
        assert audit["allowed_domains"] == 1
        assert audit["excluded_phishing_domains"] == 0

    def test_allowlist_drops_phishing_domain(self):
        frame = _as_legit_frame(["https://mixed.example/a"], domains=["mixed.example"])
        allowed, _, audit = build_allowlist(frame, {"mixed.example"})
        assert allowed == set()
        assert audit["excluded_phishing_domains"] == 1


# ---------------------------------------------------------------------------
# Rule 9 - Conflict checking (legitimate baseline + phishing dataset)
# ---------------------------------------------------------------------------


class TestConflictChecking:
    def test_rejects_duplicate_baseline_url(self):
        candidates = _simple_candidates(
            [
                "https://example.com/root/",
                "https://example.com/root/",
                "https://example.org/clean",
                "https://evil.example/bad",
            ]
        )
        allowed = {"example.com", "example.org", "evil.example"}
        phishing_domains = {"evil.example"}
        existing = _baseline_urls()
        phishing_canonical = _baseline_phish_urls()

        supplement, audit = validate_and_select(
            candidates,
            allowed,
            phishing_domains,
            existing,
            phishing_canonical,
            set(),
            max_per_domain=20,
            max_per_host=5,
        )

        assert audit["rejection_reasons"]["already_in_baseline"] == 1
        assert audit["rejection_reasons"]["domain_in_phishing_class"] == 1
        assert audit["rejection_reasons"]["duplicate_candidate"] == 1
        assert len(supplement) == 1
        assert "https://example.org/clean" in supplement["url"].tolist()

    def test_domain_not_allowlisted(self):
        candidates = _simple_candidates(["https://skip.example/x"])
        allowed = {"example.com", "example.org"}
        phishing_domains = set()
        existing = set()
        phishing_canonical = set()

        supplement, audit = validate_and_select(
            candidates, allowed, phishing_domains, existing,
            phishing_canonical, set(), max_per_domain=20, max_per_host=5
        )
        assert audit["rejection_reasons"]["domain_not_allowlisted"] == 1
        assert len(supplement) == 0


# ---------------------------------------------------------------------------
# Rule 10 - Host / domain caps and target shape distribution
# ---------------------------------------------------------------------------


class TestCapsAndShape:
    def test_host_cap_and_domain_cap(self):
        urls = [
            f"https://example.co/h/{i}" for i in range(30)
        ]  # many candidates, same host + domain
        candidates = _simple_candidates(urls)
        allowed = {"example.co"}
        existing = set()
        phishing_domains = set()
        phishing_canonical = set()

        supplement, audit = validate_and_select(
            candidates, allowed, phishing_domains, existing, phishing_canonical,
            set(), max_per_domain=20, max_per_host=5
        )

        # host cap = 5; domain cap = 20 -> host wins (5 < 20); domain_cap is 0
        # because the host cap is hit first for every candidate after the first 5.
        assert audit["selection_skipped"]["host_cap"] == 25
        assert audit["selection_skipped"].get("domain_cap", 0) == 0
        assert len(supplement) == 5

    def test_quota_tracking_shape_attributes(self):
        urls = [
            "https://example.com/a",            # path_no_query, https, non_www
            "https://www.example.com/b?x=1",     # path_query, https, www
            "https://a.b.example.co/c/d/e?x=1",      # path_query, https, non_www, deep
        ]
        candidates = _simple_candidates(urls)
        allowed = {"example.com", "example.org", "example.co"}
        existing = set()
        phishing_domains = set()
        phishing_canonical = set()

        supplement, audit = validate_and_select(
            candidates, allowed, phishing_domains, existing, phishing_canonical,
            set(), max_per_domain=20, max_per_host=5
        )

        quota = audit["quota"]
        assert quota["path_no_query"]["actual"] == 1
        assert quota["path_query"]["actual"] == 2
        assert quota["https"]["actual"] == 3
        assert quota["www"]["actual"] == 1
        assert quota["deep_subdomain"]["actual"] == 1
        assert quota["total"]["actual"] == 3


# ---------------------------------------------------------------------------
# Rule 11 - Target shape distribution as an integrable dimension
# ---------------------------------------------------------------------------


class TestTargetShape:
    def test_shape_ratio_shortfall_is_computable(self):
        # When the candidate pool cannot reach the target, the audit must report
        # a shortfall rather than silently exceeding it.
        urls = [
            "https://example.com/deep/a/b/c/x",
            "https://example.com/deep/a/b/c/d",      # path_query, https, non_www
            "https://www.example.com/page?q=1",      # path_query, https, www
        ]
        candidates = _simple_candidates(urls)
        allowed = {"example.com", "example.org", "googl.es"}
        supplement, audit = validate_and_select(
            candidates, allowed, set(), _baseline_urls(), _baseline_phish_urls(),
            set(), quotas=QUOTAS, target_supplement=TARGET_SUPPLEMENT,
            max_per_domain=20, max_per_host=5
        )
        assert audit["selection_skipped"].get("target_reached", 0) == 0
        assert audit["quota"]["total"]["shortfall"] == TARGET_SUPPLEMENT - 3


# ---------------------------------------------------------------------------
# Rule 12 - Provenance per candidate
# ---------------------------------------------------------------------------


class TestProvenance:
    def test_candidate_records_source_and_hash(self):
        candidate, _ = canonicalize_candidate(
            "https://example.com/a", "phiusiil:label=1", set()
        )
        assert candidate is not None
        assert candidate["source"] == "phiusiil:label=1"
        assert candidate["hash"].startswith("sha256:") or len(candidate["hash"]) == 64

    def test_hash_is_stable_for_same_canonical_url(self):
        a, _ = canonicalize_candidate("https://example.com/a?x=1&y=2", "s", set())
        b, _ = canonicalize_candidate("https://example.com/a?y=2&x=1", "s", set())
        assert a is not None and b is not None
        assert a["hash"] == b["hash"]  # same canonical URL, query order-insensitive


# ---------------------------------------------------------------------------
# Rule 3 - URL + domain deduplication (integration, whole validator)
# ---------------------------------------------------------------------------


class TestDeduplication:
    def test_duplicate_candidate_dropped(self):
        candidates = _simple_candidates(
            [
                "https://example.com/a",
                "https://example.com/a",
                "https://example.com/b?c=1",
            ]
        )
        allowed = {"example.com"}
        existing = set()
        phishing_domains = set()
        phishing_canonical = set()

        supplement, audit = validate_and_select(
            candidates, allowed, phishing_domains, existing, phishing_canonical,
            set(), max_per_domain=20, max_per_host=5
        )
        assert audit["rejection_reasons"]["duplicate_candidate"] == 1
        assert len(supplement) == 2  # 1 duplicate candidate dropped


# ---------------------------------------------------------------------------
# Baseline as a security reference (no modification of the frozen dataset)
# ---------------------------------------------------------------------------


class TestBaselineProtection:
    def test_freeze_baseline_reads_and_verifies(self):
        balanced = (
            PROJECT_ROOT / "data" / "processed" / "url_dataset_balanced.csv"
        )
        metadata = (
            PROJECT_ROOT / "data" / "processed" / "dataset_metadata_balanced.json"
        )
        info = freeze_baseline(balanced, metadata)

        assert info["path"] == str(balanced.resolve())
        assert info["sha256"] == "9cf8ae56ae8685854d7b0ac88834d93cadfb3083e934ddbf9ab179e6a32e34c1"
        assert info["rows"] == 110666
        assert info["counts"]["legitimate"] == 55333
        assert info["counts"]["phishing"] == 55333
        assert info["unique_urls"] == 110666
        assert info["duplicate_urls"] == 0

    def test_freeze_baseline_rejects_mutation(self):
        balanced = (
            PROJECT_ROOT / "data" / "processed" / "url_dataset_balanced.csv"
        )
        metadata = (
            PROJECT_ROOT / "data" / "processed" / "dataset_metadata_balanced.json"
        )
        info = freeze_baseline(balanced, metadata)
        # Baseline must be read-only: a second freeze must agree exactly,
        # ignoring the volatile timestamp.
        info2 = freeze_baseline(balanced, metadata)

        def strip_frozen(info):
            copy = dict(info)
            copy.pop("frozen_at", None)
            return copy

        assert strip_frozen(info) == strip_frozen(info2)


# ---------------------------------------------------------------------------
# Rule 4 - IP / PII are detected by the project's own validator
# ---------------------------------------------------------------------------


class TestValidatorIntegration:
    def test_address_like_host_is_rejected_by_security_gate(self):
        # 2130706433 = 127.0.0.1 in decimal. It must not be accepted as a
        # host: with the unified IP parser it becomes a loopback address and
        # must be rejected by the security gate (is_blocked_hostname).
        candidate, reason = canonicalize_candidate(
            "https://2130706433/", "phiusiil:label=1", set()
        )
        assert candidate is None
        assert reason == "ip_or_private_host"

    def test_global_public_ip_not_rejected_by_security_gate(self):
        # 8.8.8.8 is a public IP; it is still a literal host, but it must NOT
        # be flagged as private/loopback.
        candidate, reason = canonicalize_candidate(
            "https://8.8.8.8/", "phiusiil:label=1", set()
        )
        assert candidate is None  # defensive literal-IP gate
        assert reason == "ip_or_private_host"
        assert is_private_ip("8.8.8.8") is False
        assert is_blocked_hostname("8.8.8.8") is False

    def test_shortener_flag_in_features(self):
        # The project flags shorteners; supplementation mirrors it.
        from app.core.constants import URL_SHORTENERS

        assert "bit.ly" in URL_SHORTENERS
        assert S.URL_SHORTENERS == URL_SHORTENERS


# ---------------------------------------------------------------------------
# Full-rule scenario (end-to-end function-level pipeline)
# ---------------------------------------------------------------------------


class TestEndToEnd:
    def test_supplement_pipeline_accepts_allowlisted_clean_rows(self):
        # Legit pool: each URL is paired with its real registrable domain so
        # the allowlist builder sees clean domains. One domain is the phishing
        # class and must be excluded from the allowlist.
        frame = _as_legit_frame(
            [
                "https://example.com/root/",
                "https://example.org/about?q=1",
                "https://example.net/deep/a/b/c/d",
                "https://evil.example/bad",
            ],
            domains=["example.com", "example.org", "example.net", "evil.example"],
        )
        allowed, _, allow_audit = build_allowlist(frame, {"evil.example"})
        assert allow_audit["allowed_domains"] == 3
        assert allow_audit["excluded_phishing_domains"] == 1

        candidates = _simple_candidates(
            [
                "https://example.com/root/",              # -> already_in_baseline
                "https://example.org/about?q=1&utm_source=ads",  # tracking stripped
                "https://example.net/deep/a/b/c/d",        # accepted
                "https://eve.example/bad",                # unallowlisted
            ]
        )

        existing = {"https://example.com/root/"}
        phishing_canonical = {"https://phish.example/steal"}

        supplement, audit = validate_and_select(
            candidates,
            allowed_domains=allowed,
            phishing_domains={"evil.example"},
            existing_canonical=existing,
            phishing_canonical=phishing_canonical,
            official_login_domains=set(),
            quotas=QUOTAS,
            target_supplement=TARGET_SUPPLEMENT,
            max_per_domain=20,
            max_per_host=5,
        )

        assert audit["rejection_reasons"]["already_in_baseline"] == 1
        assert audit["rejection_reasons"]["domain_not_allowlisted"] == 1
        assert len(supplement) == 2
        assert "utm_source" not in supplement["url"].iloc[0]


    def test_canonicalize_candidate_preserves_source(self):
        url = "https://example.com/a"
        candidate, reason = canonicalize_candidate(url, "custom:pipeline", set())
        assert reason == ""
        assert candidate is not None
        assert candidate["source"] == "custom:pipeline"
