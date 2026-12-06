"""Stage 2F legitimate URL supplementation and leakage-free split builder."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

from app.core.constants import (  # noqa: E402
    EXECUTABLE_EXTENSIONS,
    SENSITIVE_QUERY_KEYS,
    URL_SHORTENERS,
)
from app.core.url_validator import (  # noqa: E402
    URLValidationError,
    normalize_url,
    registrable_domain,
)
from app.ml.datasets.providers import (  # noqa: E402
    PROVIDER_GROUP_VERSION,
    provider_for_domain,
)

DEFAULT_BASELINE = ROOT / "data" / "processed" / "url_dataset_balanced.csv"
DEFAULT_BASELINE_METADATA = (
    ROOT / "data" / "processed" / "dataset_metadata_balanced.json"
)
DEFAULT_POLICY = ROOT / "app" / "ml" / "datasets" / "conflict_policy.json"
DEFAULT_PROVIDERS = ROOT / "app" / "ml" / "datasets" / "providers.py"
DEFAULT_PHIUSIIL = (
    ROOT
    / "data"
    / "raw"
    / "phiusiil"
    / "PhiUSIIL_Phishing_URL_Dataset.csv"
)
DEFAULT_SUPPLEMENT = ROOT / "data" / "processed" / "legit_supplement.csv"
DEFAULT_FINAL = ROOT / "data" / "processed" / "url_dataset_final.csv"
DEFAULT_METADATA = ROOT / "data" / "processed" / "dataset_metadata_final.json"
DEFAULT_AUDIT = ROOT / "data" / "processed" / "supplementation_audit.json"
DEFAULT_MANIFEST = ROOT / "data" / "processed" / "split_manifest.json"
DEFAULT_ALLOWLIST = (
    ROOT / "data" / "processed" / "legit_domain_allowlist.csv"
)

TARGET_SUPPLEMENT = 25_000
OLD_ROOT_KEEP = 30_333
SPLIT_RATIOS = {"train": 0.70, "calibration": 0.10, "test": 0.20}
SPLIT_SALT = "linkguard-stage2f-split-v1"
ROOT_SALT = "linkguard-stage2f-root-v1"
CANDIDATE_SALT = "linkguard-stage2f-candidate-v1"

QUOTAS: dict[str, int] = {
    "path_no_query": 16_700,
    "path_query": 8_300,
    "http": 2_767,
    "https": 22_233,
    "www": 2_867,
    "non_www": 22_133,
    "deep_subdomain": 5_000,
    "official_login": 2_500,
}

PHIUSIIL_SOURCE_URL = (
    "https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset"
)

TRACKING_PREFIXES = ("utm_", "mc_", "ga_", "pk_", "hsa_", "oly_", "vero_")
TRACKING_KEYS = {
    "fbclid",
    "gclid",
    "dclid",
    "msclkid",
    "yclid",
    "igshid",
    "mkt_tok",
    "_ga",
    "_gl",
    "ref_src",
    "ref_url",
    "sourceid",
    "campaignid",
}
LOGIN_TOKENS = (
    "login",
    "log-in",
    "signin",
    "sign-in",
    "sign_on",
    "sign-on",
    "auth",
    "sso",
    "session",
    "users/sign_in",
)
PARKED_MARKETPLACES = {
    "sedo.com",
    "dan.com",
    "afternic.com",
    "hugedomains.com",
    "buydomains.com",
    "parkingcrew.net",
    "bodis.com",
    "above.com",
    "parklogic.com",
    "domainmarket.com",
    "undeveloped.com",
    "brandbucket.com",
}
PARKED_TOKENS = (
    "domain-for-sale",
    "buy-this-domain",
    "parked-domain",
    "this-domain-is-for-sale",
    "domain is for sale",
)
EMAIL_RE = re.compile(
    r"[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}",
    flags=re.IGNORECASE,
)


@dataclass(frozen=True)
class Candidate:
    url: str
    domain: str
    host: str
    scheme: str
    path: str
    query: str
    source: str
    root: bool
    has_query: bool
    www: bool
    deep_subdomain: bool
    official_login: bool
    priority: int
    hash: str


def _plain(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    if isinstance(value, (np.integer,)):
        return int(value)
    if isinstance(value, (np.floating,)):
        return float(value)
    if isinstance(value, np.ndarray):
        return value.tolist()
    if hasattr(value, "item"):
        return value.item()
    return value


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, default=_plain)
        handle.write("\n")


def _read_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def _is_tracking(key: str) -> bool:
    lowered = key.strip().lower()
    return lowered in TRACKING_KEYS or lowered.startswith(TRACKING_PREFIXES)


def _canonical_key(url: str) -> str:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return url.strip().lower()
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    try:
        port = parsed.port
    except ValueError:
        port = None
    if port in (80, 443):
        port = None
    netloc = host if port is None else f"{host}:{port}"
    path = parsed.path or "/"
    pairs = [
        (key, value)
        for key, value in parse_qsl(parsed.query, keep_blank_values=True)
        if not _is_tracking(key)
    ]
    query = urlencode(sorted(pairs), doseq=True)
    return urlunsplit((scheme, netloc, path, query, ""))


def _shape(frame: pd.DataFrame, official_login_domains: set[str] | None = None) -> dict[str, Any]:
    if frame.empty:
        return {
            "rows": 0,
            "root": 0,
            "path": 0,
            "query": 0,
            "http": 0,
            "https": 0,
            "www": 0,
            "non_www": 0,
            "deep_subdomain": 0,
            "official_login": 0,
        }
    parsed = frame["url"].astype(str).map(urlsplit)
    hosts = parsed.map(lambda item: (item.hostname or "").lower())
    paths = parsed.map(lambda item: item.path or "/")
    queries = parsed.map(lambda item: item.query)
    schemes = parsed.map(lambda item: item.scheme.lower())
    domains = frame["domain"].astype(str)
    roots = paths.isin(["", "/"])
    www = hosts.str.startswith("www.")
    deep = (hosts != domains) & (~www)
    login_domains = official_login_domains or set()
    login = [
        domain in login_domains
        and any(token in unquote(path).lower() for token in LOGIN_TOKENS)
        for domain, path in zip(domains, paths)
    ]
    rows = int(len(frame))
    return {
        "rows": rows,
        "root": int(roots.sum()),
        "path": int((~roots).sum()),
        "query": int((queries != "").sum()),
        "http": int((schemes == "http").sum()),
        "https": int((schemes == "https").sum()),
        "www": int(www.sum()),
        "non_www": int((~www).sum()),
        "deep_subdomain": int(deep.sum()),
        "official_login": int(sum(login)),
        "root_pct": round(100 * roots.mean(), 2),
        "path_pct": round(100 * (~roots).mean(), 2),
        "query_pct": round(100 * (queries != "").mean(), 2),
        "http_pct": round(100 * (schemes == "http").mean(), 2),
        "https_pct": round(100 * (schemes == "https").mean(), 2),
        "www_pct": round(100 * www.mean(), 2),
        "non_www_pct": round(100 * (~www).mean(), 2),
        "deep_subdomain_pct": round(100 * deep.mean(), 2),
        "official_login_pct": round(100 * (sum(login) / rows), 2),
    }


def freeze_baseline(
    baseline_path: Path = DEFAULT_BASELINE,
    metadata_path: Path = DEFAULT_BASELINE_METADATA,
    policy_path: Path = DEFAULT_POLICY,
    provider_path: Path = DEFAULT_PROVIDERS,
    expected_rows: int | None = 110_666,
    expected_legit: int | None = 55_333,
    expected_phish: int | None = 55_333,
) -> dict[str, Any]:
    if not baseline_path.exists():
        raise FileNotFoundError(f"Baseline dataset not found: {baseline_path}")
    frame = pd.read_csv(baseline_path, usecols=["url", "label", "domain"])
    frame = frame.dropna(subset=["url", "label", "domain"]).copy()
    frame["url"] = frame["url"].astype(str).str.strip()
    frame["label"] = frame["label"].astype(int)
    frame["domain"] = frame["domain"].astype(str).str.strip()
    counts = {
        "legitimate": int((frame["label"] == 0).sum()),
        "phishing": int((frame["label"] == 1).sum()),
        "total": int(len(frame)),
    }
    if expected_rows is not None and counts["total"] != expected_rows:
        raise ValueError(
            f"Baseline row count changed: {counts['total']} != {expected_rows}"
        )
    if expected_legit is not None and counts["legitimate"] != expected_legit:
        raise ValueError(
            "Baseline legitimate count changed: "
            f"{counts['legitimate']} != {expected_legit}"
        )
    if expected_phish is not None and counts["phishing"] != expected_phish:
        raise ValueError(
            "Baseline phishing count changed: "
            f"{counts['phishing']} != {expected_phish}"
        )
    duplicates = int(frame["url"].duplicated().sum())
    if duplicates:
        raise ValueError(f"Baseline contains {duplicates} duplicate URLs.")
    policy = _read_json(policy_path)
    metadata = _read_json(metadata_path) if metadata_path.exists() else {}
    return {
        "frozen_at": datetime.now(timezone.utc).isoformat(),
        "path": str(baseline_path.resolve()),
        "sha256": _sha256_file(baseline_path),
        "rows": counts["total"],
        "counts": counts,
        "unique_urls": int(frame["url"].nunique()),
        "unique_domains": int(frame["domain"].nunique()),
        "duplicate_urls": duplicates,
        "shape": _shape(frame),
        "metadata_path": str(metadata_path.resolve()) if metadata_path.exists() else "",
        "metadata_sha256": _sha256_file(metadata_path) if metadata_path.exists() else "",
        "metadata": metadata,
        "policy_path": str(policy_path.resolve()),
        "policy_sha256": _sha256_file(policy_path),
        "policy_version": policy.get("policy_version"),
        "provider_group_version": PROVIDER_GROUP_VERSION,
        "provider_path": str(provider_path.resolve()),
        "provider_sha256": _sha256_file(provider_path),
    }


def load_phiusiil(
    raw_path: Path = DEFAULT_PHIUSIIL,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    if not raw_path.exists():
        raise FileNotFoundError(f"PhiUSIIL source not found: {raw_path}")
    raw = pd.read_csv(raw_path, usecols=["URL", "Domain", "label"])
    raw = raw.dropna(subset=["URL", "label"]).copy()
    raw["URL"] = raw["URL"].astype(str).str.strip()
    raw["label"] = raw["label"].astype(int)
    rows: list[dict[str, Any]] = []
    invalid = 0
    for url, raw_label in zip(raw["URL"], raw["label"]):
        try:
            normalized = normalize_url(url)
        except URLValidationError:
            invalid += 1
            continue
        domain = normalized.registrable_domain or registrable_domain(
            normalized.hostname
        )
        if not domain:
            invalid += 1
            continue
        rows.append(
            {
                "url": normalized.url,
                "label": 0 if int(raw_label) == 1 else 1,
                "domain": domain,
                "source": "PhiUSIIL:label=1" if int(raw_label) == 1 else "PhiUSIIL:label=0",
            }
        )
    frame = pd.DataFrame(rows)
    info = {
        "name": "phiusiil",
        "path": str(raw_path.resolve()),
        "sha256": _sha256_file(raw_path),
        "source_url": PHIUSIIL_SOURCE_URL,
        "label_semantics": "raw label=1 legitimate, raw label=0 phishing",
        "status": "available",
        "source_rows": int(len(raw)),
        "valid_rows": int(len(frame)),
        "invalid_rows": invalid,
        "legitimate_rows": int((frame["label"] == 0).sum()),
        "phishing_rows": int((frame["label"] == 1).sum()),
        "legitimate_domains": int(
            frame.loc[frame["label"] == 0, "domain"].nunique()
        ),
        "shape": {
            "legitimate": _shape(frame[frame["label"] == 0]),
            "phishing": _shape(frame[frame["label"] == 1]),
        },
    }
    return frame, info


def build_allowlist(
    legit_frame: pd.DataFrame,
    phishing_domains: set[str],
    allowlist_csv: Path | None = None,
    source_path: Path = DEFAULT_PHIUSIIL,
) -> tuple[set[str], pd.DataFrame, dict[str, Any]]:
    records: list[dict[str, Any]] = []
    source_counts: dict[str, int] = {}
    excluded = 0
    for domain, group in legit_frame.groupby("domain"):
        domain = str(domain).strip().lower()
        if not domain:
            continue
        if domain in phishing_domains:
            excluded += 1
            continue
        records.append(
            {
                "domain": domain,
                "source": "PhiUSIIL:label=1",
                "source_path": str(source_path.resolve()),
                "source_url": PHIUSIIL_SOURCE_URL,
                "source_label": "legitimate",
                "source_rows": int(len(group)),
            }
        )
        source_counts["PhiUSIIL:label=1"] = source_counts.get(
            "PhiUSIIL:label=1", 0
        ) + 1
    if allowlist_csv is not None and allowlist_csv.exists():
        extra = pd.read_csv(allowlist_csv)
        if "domain" not in extra.columns:
            raise ValueError("Allowlist CSV must contain a 'domain' column.")
        for _, row in extra.iterrows():
            domain = str(row["domain"]).strip().lower()
            if not domain or domain in phishing_domains:
                excluded += 1
                continue
            source = str(row.get("source", allowlist_csv.name))
            records.append(
                {
                    "domain": domain,
                    "source": source,
                    "source_path": str(allowlist_csv.resolve()),
                    "source_url": str(row.get("source_url", "")),
                    "source_label": str(row.get("source_label", "legitimate")),
                    "source_rows": int(row.get("source_rows", 1) or 1),
                }
            )
            source_counts[source] = source_counts.get(source, 0) + 1
    allowlist_frame = pd.DataFrame(records)
    if not allowlist_frame.empty:
        allowlist_frame = (
            allowlist_frame.sort_values(["domain", "source"])
            .drop_duplicates(subset=["domain"], keep="first")
            .reset_index(drop=True)
        )
    allowed = set(allowlist_frame["domain"]) if not allowlist_frame.empty else set()
    audit = {
        "sources": source_counts,
        "allowed_domains": len(allowed),
        "excluded_phishing_domains": excluded,
        "allowlist_csv": str(allowlist_csv.resolve()) if allowlist_csv else "",
    }
    return allowed, allowlist_frame, audit


def _candidate_priority(
    scheme: str,
    www: bool,
    deep: bool,
    login: bool,
) -> int:
    score = 0
    if login:
        score += 8
    if deep:
        score += 6
    if scheme == "http":
        score += 5
    if www:
        score += 4
    if not www:
        score += 2
    if scheme == "https":
        score += 2
    return score


def canonicalize_candidate(
    raw_url: str,
    source: str,
    official_login_domains: set[str],
) -> tuple[dict[str, Any] | None, str]:
    try:
        normalized = normalize_url(str(raw_url), max_length=2048)
    except URLValidationError:
        return None, "invalid_url"
    if normalized.had_userinfo:
        return None, "userinfo"
    if normalized.is_ip or normalized.is_private:
        return None, "ip_or_private_host"
    if normalized.had_unicode_host or "xn--" in normalized.hostname:
        return None, "unicode_or_punycode_host"
    domain = normalized.registrable_domain or registrable_domain(
        normalized.hostname
    )
    if not domain:
        return None, "missing_registrable_domain"
    host = normalized.hostname.lower()
    if domain in URL_SHORTENERS:
        return None, "shortener"
    if host in PARKED_MARKETPLACES:
        return None, "parked_marketplace"
    lowered_path = unquote(normalized.path).lower()
    lowered_query = unquote(normalized.query).lower()
    if any(token in lowered_path or token in lowered_query for token in PARKED_TOKENS):
        return None, "parked_domain"
    pairs = parse_qsl(normalized.query, keep_blank_values=True)
    if any(key.lower() in SENSITIVE_QUERY_KEYS for key, _ in pairs):
        return None, "sensitive_query"
    filtered_pairs = [
        (key, value) for key, value in pairs if not _is_tracking(key)
    ]
    if EMAIL_RE.search(lowered_path) or any(
        EMAIL_RE.search(value) for _, value in filtered_pairs
    ):
        return None, "pii_in_url"
    last_segment = normalized.path.rstrip("/").rsplit("/", 1)[-1]
    extension = (
        last_segment.rsplit(".", 1)[-1].lower() if "." in last_segment else ""
    )
    if extension in EXECUTABLE_EXTENSIONS:
        return None, "executable_extension"
    query = urlencode(sorted(filtered_pairs), doseq=True)
    canonical_url = urlunsplit(
        (
            normalized.scheme,
            normalized.host_for_url,
            normalized.path or "/",
            query,
            "",
        )
    )
    path = normalized.path or "/"
    root = path in ("", "/")
    www = host.startswith("www.")
    deep = host != domain and not www
    official_login = domain in official_login_domains and any(
        token in lowered_path for token in LOGIN_TOKENS
    )
    provider = provider_for_domain(domain)
    if provider and not official_login:
        return None, "free_host_or_provider"
    return (
        {
            "url": canonical_url,
            "domain": domain,
            "host": host,
            "scheme": normalized.scheme,
            "path": path,
            "query": query,
            "source": source,
            "root": root,
            "has_query": query != "",
            "www": www,
            "deep_subdomain": deep,
            "official_login": official_login,
            "hash": _sha256_text(f"{CANDIDATE_SALT}|{canonical_url}"),
        },
        "",
    )


def collect_candidates(
    raw_frame: pd.DataFrame,
    candidate_csvs: Iterable[Path] = (),
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    candidates: list[dict[str, Any]] = []
    source_counts: dict[str, int] = {}
    legit = raw_frame[raw_frame["label"] == 0]
    for url, source in zip(legit["url"], legit["source"]):
        candidates.append({"url": url, "source": source})
        source_counts[source] = source_counts.get(source, 0) + 1
    for path in candidate_csvs:
        if not path.exists():
            continue
        frame = pd.read_csv(path)
        if "url" not in frame.columns:
            raise ValueError(f"Candidate CSV missing 'url' column: {path}")
        source_column = "source" if "source" in frame.columns else None
        for _, row in frame.iterrows():
            source = (
                str(row[source_column])
                if source_column
                else f"candidate:{path.name}"
            )
            candidates.append({"url": str(row["url"]), "source": source})
            source_counts[source] = source_counts.get(source, 0) + 1
    return candidates, source_counts


def validate_and_select(
    candidates: list[dict[str, Any]],
    allowed_domains: set[str],
    phishing_domains: set[str],
    existing_canonical: set[str],
    phishing_canonical: set[str],
    official_login_domains: set[str],
    quotas: dict[str, int] = QUOTAS,
    target_supplement: int = TARGET_SUPPLEMENT,
    max_per_domain: int = 20,
    max_per_host: int = 5,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    rejection_reasons: dict[str, int] = {}
    seen_canonical: set[str] = set()
    accepted: list[dict[str, Any]] = []
    domain_counts: dict[str, int] = {}
    host_counts: dict[str, int] = {}
    counts = {
        "path_no_query": 0,
        "path_query": 0,
        "http": 0,
        "https": 0,
        "www": 0,
        "non_www": 0,
        "deep_subdomain": 0,
        "official_login": 0,
    }

    for row in candidates:
        source = str(row.get("source", ""))
        candidate, reason = canonicalize_candidate(
            str(row.get("url", "")), source, official_login_domains
        )
        if candidate is None:
            rejection_reasons[reason] = rejection_reasons.get(reason, 0) + 1
            continue
        canonical = _canonical_key(candidate["url"])
        if canonical in seen_canonical:
            rejection_reasons["duplicate_candidate"] = (
                rejection_reasons.get("duplicate_candidate", 0) + 1
            )
            continue
        seen_canonical.add(canonical)
        if canonical in existing_canonical:
            rejection_reasons["already_in_baseline"] = (
                rejection_reasons.get("already_in_baseline", 0) + 1
            )
            continue
        if canonical in phishing_canonical:
            rejection_reasons["label_conflict_phishing_url"] = (
                rejection_reasons.get("label_conflict_phishing_url", 0) + 1
            )
            continue
        domain = candidate["domain"]
        if domain not in allowed_domains:
            rejection_reasons["domain_not_allowlisted"] = (
                rejection_reasons.get("domain_not_allowlisted", 0) + 1
            )
            continue
        if domain in phishing_domains:
            rejection_reasons["domain_in_phishing_class"] = (
                rejection_reasons.get("domain_in_phishing_class", 0) + 1
            )
            continue
        if candidate["root"]:
            rejection_reasons["root_quota_zero"] = (
                rejection_reasons.get("root_quota_zero", 0) + 1
            )
            continue
        candidate["priority"] = _candidate_priority(
            candidate["scheme"],
            candidate["www"],
            candidate["deep_subdomain"],
            candidate["official_login"],
        )
        accepted.append(candidate)

    accepted.sort(key=lambda item: (-item["priority"], item["hash"]))
    selected: list[dict[str, Any]] = []
    selection_skipped: dict[str, int] = {}
    for candidate in accepted:
        domain = candidate["domain"]
        host = candidate["host"]
        if domain_counts.get(domain, 0) >= max_per_domain:
            selection_skipped["domain_cap"] = (
                selection_skipped.get("domain_cap", 0) + 1
            )
            continue
        if host_counts.get(host, 0) >= max_per_host:
            selection_skipped["host_cap"] = (
                selection_skipped.get("host_cap", 0) + 1
            )
            continue
        bucket = "path_query" if candidate["has_query"] else "path_no_query"
        attributes = [
            bucket,
            candidate["scheme"],
            "www" if candidate["www"] else "non_www",
        ]
        if candidate["deep_subdomain"]:
            attributes.append("deep_subdomain")
        if candidate["official_login"]:
            attributes.append("official_login")
        if any(counts[attr] >= quotas[attr] for attr in attributes):
            selection_skipped["quota_full"] = (
                selection_skipped.get("quota_full", 0) + 1
            )
            continue
        if len(selected) >= target_supplement:
            selection_skipped["target_reached"] = (
                selection_skipped.get("target_reached", 0) + 1
            )
            continue
        selected.append(candidate)
        domain_counts[domain] = domain_counts.get(domain, 0) + 1
        host_counts[host] = host_counts.get(host, 0) + 1
        for attr in attributes:
            counts[attr] += 1

    selected.sort(key=lambda item: item["hash"])
    supplement = pd.DataFrame(
        [
            {
                "url": item["url"],
                "label": 0,
                "domain": item["domain"],
                "source": item["source"],
            }
            for item in selected
        ]
    )
    if supplement.empty:
        supplement = pd.DataFrame(columns=["url", "label", "domain", "source"])
    quota_audit = {}
    for key, target in quotas.items():
        actual = int(counts.get(key, 0))
        quota_audit[key] = {
            "target": int(target),
            "actual": actual,
            "shortfall": max(0, int(target) - actual),
        }
    quota_audit["total"] = {
        "target": int(target_supplement),
        "actual": int(len(supplement)),
        "shortfall": max(0, int(target_supplement) - int(len(supplement))),
    }
    audit = {
        "candidate_rows_seen": int(len(candidates)),
        "rejection_reasons": rejection_reasons,
        "selection_skipped": selection_skipped,
        "quota": quota_audit,
        "unique_domains_selected": int(supplement["domain"].nunique()),
        "selected_rows": int(len(supplement)),
        "caps": {"max_per_domain": max_per_domain, "max_per_host": max_per_host},
    }
    return supplement, audit


def _load_existing_sets(
    baseline: pd.DataFrame,
    raw_frame: pd.DataFrame,
) -> tuple[set[str], set[str]]:
    existing = {
        _canonical_key(url) for url in baseline["url"].astype(str)
    }
    phishing = {
        _canonical_key(url)
        for url in baseline.loc[baseline["label"] == 1, "url"].astype(str)
    }
    phishing.update(
        _canonical_key(url)
        for url in raw_frame.loc[raw_frame["label"] == 1, "url"].astype(str)
    )
    return existing, phishing


def build_final_dataset(
    baseline: pd.DataFrame,
    supplement: pd.DataFrame,
    old_root_keep: int = OLD_ROOT_KEEP,
    target_supplement: int = TARGET_SUPPLEMENT,
    root_salt: str = ROOT_SALT,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    legit = baseline[baseline["label"] == 0].copy()
    legit["_hash"] = [
        _sha256_text(f"{root_salt}|{url}") for url in legit["url"].astype(str)
    ]
    roots = legit[legit["url"].astype(str).map(lambda value: urlsplit(value).path in ("", "/"))]
    old_roots = roots.sort_values("_hash").head(old_root_keep)
    old_count = int(len(old_roots))
    if old_count < old_root_keep:
        shortage = old_root_keep - old_count
    else:
        shortage = 0
    parts = [
        old_roots[["url", "label", "domain"]],
        supplement[["url", "label", "domain"]],
        baseline.loc[baseline["label"] == 1, ["url", "label", "domain"]],
    ]
    final = pd.concat(parts, ignore_index=True)
    final["url"] = final["url"].astype(str).str.strip()
    final["label"] = final["label"].astype(int)
    final["domain"] = final["domain"].astype(str).str.strip()
    duplicates = int(final["url"].duplicated().sum())
    if duplicates:
        raise RuntimeError(f"Final dataset contains {duplicates} duplicate URLs.")
    final["provider_group"] = [
        provider_for_domain(domain) for domain in final["domain"]
    ]
    final["group_id"] = [
        provider if provider else domain
        for provider, domain in zip(final["provider_group"], final["domain"])
    ]
    counts = {
        "old_root_legitimate": int((old_roots["label"] == 0).sum()),
        "supplement_legitimate": int(len(supplement)),
        "phishing": int((final["label"] == 1).sum()),
        "total": int(len(final)),
        "legitimate": int((final["label"] == 0).sum()),
    }
    audit = {
        "old_root_requested": int(old_root_keep),
        "old_root_actual": old_count,
        "old_root_shortfall": int(shortage),
        "counts": counts,
        "class_balance": counts["legitimate"] == counts["phishing"],
        "supplement_target_met": int(len(supplement)) == target_supplement,
        "duplicate_urls": duplicates,
    }
    return final, audit


def _group_stats(frame: pd.DataFrame, salt: str = SPLIT_SALT) -> pd.DataFrame:
    stats = (
        frame.groupby("group_id")
        .agg(
            rows=("url", "size"),
            legit=("label", lambda values: int((values == 0).sum())),
            phish=("label", lambda values: int((values == 1).sum())),
        )
        .reset_index()
    )
    stats["multi_label"] = (stats["legit"] > 0) & (stats["phish"] > 0)
    stats["hash"] = [
        _sha256_text(f"{salt}|{group_id}")
        for group_id in stats["group_id"]
    ]
    return stats


def split_dataset(
    frame: pd.DataFrame,
    ratios: dict[str, float] = SPLIT_RATIOS,
    salt: str = SPLIT_SALT,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    if set(ratios) != {"train", "calibration", "test"}:
        raise ValueError("Split ratios must define train, calibration, and test.")
    total_ratio = sum(ratios.values())
    if abs(total_ratio - 1.0) > 1e-9:
        raise ValueError("Split ratios must sum to 1.0.")
    stats = _group_stats(frame, salt=salt)
    split_names = ["train", "calibration", "test"]
    total_rows = int(stats["rows"].sum())
    total_label = {
        0: int(stats["legit"].sum()),
        1: int(stats["phish"].sum()),
    }
    targets_total = np.array([ratios[name] * total_rows for name in split_names])
    targets_label = {
        label: np.array([ratios[name] * total_label[label] for name in split_names])
        for label in (0, 1)
    }
    current_total = np.zeros(3)
    current_label = {0: np.zeros(3), 1: np.zeros(3)}
    assignment: dict[str, str] = {}

    multi = stats[stats["multi_label"]].sort_values("hash")
    for _, group in multi.iterrows():
        remaining = targets_total - current_total
        index = int(np.argmax(remaining))
        assignment[str(group["group_id"])] = split_names[index]
        current_total[index] += int(group["rows"])
        current_label[0][index] += int(group["legit"])
        current_label[1][index] += int(group["phish"])

    for label in (0, 1):
        column = "legit" if label == 0 else "phish"
        single = stats[
            (stats[column] > 0) & (~stats["multi_label"])
        ].sort_values(["rows", "hash"])
        if len(single) < 3:
            raise ValueError(
                f"Need at least 3 single-label groups for label {label}, "
                f"found {len(single)}."
            )
        for index, split_name in enumerate(split_names):
            group = single.iloc[index]
            assignment[str(group["group_id"])] = split_name
            current_total[index] += int(group["rows"])
            current_label[label][index] += int(group["rows"])
        for _, group in single.iloc[3:].sort_values("hash").iterrows():
            remaining = targets_label[label] - current_label[label]
            index = int(np.argmax(remaining))
            assignment[str(group["group_id"])] = split_names[index]
            current_total[index] += int(group["rows"])
            current_label[label][index] += int(group["rows"])

    result = frame.copy()
    result["split"] = result["group_id"].map(assignment)
    if result["split"].isna().any():
        missing = int(result["split"].isna().sum())
        raise RuntimeError(f"{missing} rows were not assigned to a split.")

    domain_sets = {
        name: set(result.loc[result["split"] == name, "domain"])
        for name in split_names
    }
    provider_sets = {
        name: set(
            result.loc[
                (result["split"] == name)
                & (result["provider_group"].fillna("") != ""),
                "provider_group",
            ]
        )
        for name in split_names
    }
    url_sets = {
        name: set(result.loc[result["split"] == name, "url"])
        for name in split_names
    }
    overlaps = {}
    for left in range(3):
        for right in range(left + 1, 3):
            a, b = split_names[left], split_names[right]
            overlaps[f"{a}__{b}"] = {
                "domain_overlap": len(domain_sets[a] & domain_sets[b]),
                "provider_overlap": len(provider_sets[a] & provider_sets[b]),
                "url_overlap": len(url_sets[a] & url_sets[b]),
            }
    split_counts = {}
    for name in split_names:
        subset = result[result["split"] == name]
        split_counts[name] = {
            "rows": int(len(subset)),
            "legitimate": int((subset["label"] == 0).sum()),
            "phishing": int((subset["label"] == 1).sum()),
            "domains": int(subset["domain"].nunique()),
            "provider_groups": int(
                subset.loc[subset["provider_group"] != "", "provider_group"].nunique()
            ),
            "both_labels": bool(subset["label"].nunique() == 2),
            "row_share": round(len(subset) / len(result), 6),
        }
    assignment_text = "\n".join(
        f"{group_id}\t{assignment[group_id]}"
        for group_id in sorted(assignment)
    )
    manifest = {
        "strategy": "group_provider_or_domain_greedy",
        "salt": salt,
        "ratios": ratios,
        "counts": split_counts,
        "overlaps": overlaps,
        "all_both_labels": all(
            split_counts[name]["both_labels"] for name in split_names
        ),
        "domain_overlap_zero": all(
            value["domain_overlap"] == 0 for value in overlaps.values()
        ),
        "provider_overlap_zero": all(
            value["provider_overlap"] == 0 for value in overlaps.values()
        ),
        "url_overlap_zero": all(
            value["url_overlap"] == 0 for value in overlaps.values()
        ),
        "group_assignment_sha256": _sha256_text(assignment_text),
        "groups": int(len(assignment)),
    }
    return result, manifest


def _known_source_status(paths: dict[str, Path]) -> dict[str, Any]:
    result = {}
    for name, path in paths.items():
        result[name] = {
            "path": str(path.resolve()),
            "exists": path.exists(),
            "status": "available" if path.exists() else "missing",
        }
        if path.exists():
            result[name]["sha256"] = _sha256_file(path)
    return result


def run_supplementation(
    baseline_path: Path = DEFAULT_BASELINE,
    baseline_metadata_path: Path = DEFAULT_BASELINE_METADATA,
    policy_path: Path = DEFAULT_POLICY,
    provider_path: Path = DEFAULT_PROVIDERS,
    raw_path: Path = DEFAULT_PHIUSIIL,
    supplement_path: Path = DEFAULT_SUPPLEMENT,
    final_path: Path = DEFAULT_FINAL,
    metadata_path: Path = DEFAULT_METADATA,
    audit_path: Path = DEFAULT_AUDIT,
    manifest_path: Path = DEFAULT_MANIFEST,
    allowlist_path: Path = DEFAULT_ALLOWLIST,
    candidate_csvs: Iterable[Path] = (),
    allowlist_csv: Path | None = None,
    official_login_csv: Path | None = None,
    target_supplement: int = TARGET_SUPPLEMENT,
    old_root_keep: int = OLD_ROOT_KEEP,
    expected_rows: int | None = 110_666,
    expected_legit: int | None = 55_333,
    expected_phish: int | None = 55_333,
    quotas: dict[str, int] = QUOTAS,
) -> dict[str, Any]:
    outputs = {
        supplement_path.resolve(),
        final_path.resolve(),
        metadata_path.resolve(),
        audit_path.resolve(),
        manifest_path.resolve(),
        allowlist_path.resolve(),
    }
    protected = {baseline_path.resolve(), raw_path.resolve(), policy_path.resolve()}
    if outputs & protected:
        raise ValueError("Refusing to overwrite a source or policy file.")

    baseline_info = freeze_baseline(
        baseline_path=baseline_path,
        metadata_path=baseline_metadata_path,
        policy_path=policy_path,
        provider_path=provider_path,
        expected_rows=expected_rows,
        expected_legit=expected_legit,
        expected_phish=expected_phish,
    )
    baseline = pd.read_csv(baseline_path, usecols=["url", "label", "domain"])
    baseline["url"] = baseline["url"].astype(str).str.strip()
    baseline["label"] = baseline["label"].astype(int)
    baseline["domain"] = baseline["domain"].astype(str).str.strip()

    raw_frame, raw_info = load_phiusiil(raw_path)
    phishing_domains = set(
        baseline.loc[baseline["label"] == 1, "domain"].astype(str)
    )
    phishing_domains.update(
        raw_frame.loc[raw_frame["label"] == 1, "domain"].astype(str)
    )
    allowed_domains, allowlist_frame, allowlist_audit = build_allowlist(
        raw_frame[raw_frame["label"] == 0],
        phishing_domains,
        allowlist_csv=allowlist_csv,
        source_path=raw_path,
    )
    official_login_domains: set[str] = set()
    official_login_paths: list[Path] = []
    if official_login_csv is not None and official_login_csv.exists():
        official_login_paths.append(official_login_csv)
        login_frame = pd.read_csv(official_login_csv)
        if "url" not in login_frame.columns:
            raise ValueError("Official login CSV must contain a 'url' column.")
        for url in login_frame["url"].astype(str):
            try:
                normalized = normalize_url(url)
            except URLValidationError:
                continue
            domain = normalized.registrable_domain or registrable_domain(
                normalized.hostname
            )
            if domain:
                official_login_domains.add(domain)
                allowed_domains.add(domain)

    all_candidate_paths = list(candidate_csvs)
    all_candidate_paths.extend(official_login_paths)
    candidates, candidate_source_counts = collect_candidates(
        raw_frame, all_candidate_paths
    )
    existing_canonical, phishing_canonical = _load_existing_sets(
        baseline, raw_frame
    )
    supplement, selection_audit = validate_and_select(
        candidates,
        allowed_domains=allowed_domains,
        phishing_domains=phishing_domains,
        existing_canonical=existing_canonical,
        phishing_canonical=phishing_canonical,
        official_login_domains=official_login_domains,
        quotas=quotas,
        target_supplement=target_supplement,
    )
    final, final_audit = build_final_dataset(
        baseline,
        supplement,
        old_root_keep=old_root_keep,
        target_supplement=target_supplement,
    )
    final_with_split, split_manifest = split_dataset(final)

    allowlist_path.parent.mkdir(parents=True, exist_ok=True)
    if allowlist_frame.empty:
        pd.DataFrame(
            columns=[
                "domain",
                "source",
                "source_path",
                "source_url",
                "source_label",
                "source_rows",
            ]
        ).to_csv(allowlist_path, index=False)
    else:
        allowlist_frame.to_csv(allowlist_path, index=False)

    supplement_path.parent.mkdir(parents=True, exist_ok=True)
    supplement.to_csv(supplement_path, index=False)
    final_with_split[
        ["url", "label", "domain", "provider_group", "group_id", "split"]
    ].to_csv(final_path, index=False)

    known_sources = _known_source_status(
        {
            "phiusiil_raw": raw_path,
            "tranco": ROOT / "data" / "raw" / "tranco.csv",
            "common_crawl": ROOT / "data" / "raw" / "common_crawl_urls.csv",
            "official_login_allowlist": (
                official_login_csv
                if official_login_csv is not None
                else ROOT / "data" / "raw" / "official_login_allowlist.csv"
            ),
        }
    )
    audit = {
        "stage": "2F",
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "baseline": baseline_info,
        "policy": {
            "path": str(policy_path.resolve()),
            "sha256": _sha256_file(policy_path),
            "version": baseline_info.get("policy_version"),
            "modified": False,
        },
        "provider_groups": {
            "path": str(provider_path.resolve()),
            "sha256": _sha256_file(provider_path),
            "version": PROVIDER_GROUP_VERSION,
            "modified": False,
        },
        "sources": known_sources,
        "phiusiil": raw_info,
        "allowlist": allowlist_audit,
        "allowlist_path": str(allowlist_path.resolve()),
        "official_login_domains": len(official_login_domains),
        "candidate_sources": candidate_source_counts,
        "selection": selection_audit,
        "target_supplement": int(target_supplement),
        "supplement_rows": int(len(supplement)),
        "supplement_shortfall": max(
            0, int(target_supplement) - int(len(supplement))
        ),
        "supplement_unique_domains": int(supplement["domain"].nunique()),
        "supplement_shape": _shape(supplement, official_login_domains),
        "final": final_audit,
        "final_shape": _shape(final_with_split[final_with_split["label"] == 0]),
        "final_phishing_shape": _shape(
            final_with_split[final_with_split["label"] == 1]
        ),
        "split": split_manifest,
        "warnings": [],
    }
    if len(supplement) < target_supplement:
        audit["warnings"].append(
            "Validated supplement is below target; no unverified rows were added."
        )
    if not final_audit["class_balance"]:
        audit["warnings"].append(
            "Final dataset is not class-balanced because the supplement is short."
        )
    if not official_login_domains:
        audit["warnings"].append(
            "No local official-login allowlist was available; official-login quota "
            "cannot be met without a verified source."
        )
    if not known_sources["tranco"]["exists"]:
        audit["warnings"].append(
            "Tranco allowlist is not present locally; no download was performed."
        )
    if not known_sources["common_crawl"]["exists"]:
        audit["warnings"].append(
            "Common Crawl candidate URLs are not present locally; no download was "
            "performed."
        )

    metadata = {
        "stage": "2F",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "baseline": baseline_info,
        "target_supplement": int(target_supplement),
        "supplement_rows": int(len(supplement)),
        "supplement_shortfall": max(
            0, int(target_supplement) - int(len(supplement))
        ),
        "supplement_unique_domains": int(supplement["domain"].nunique()),
        "final_counts": final_audit["counts"],
        "class_balance": final_audit["class_balance"],
        "supplement_target_met": final_audit["supplement_target_met"],
        "supplement_path": str(supplement_path.resolve()),
        "final_path": str(final_path.resolve()),
        "allowlist_path": str(allowlist_path.resolve()),
        "audit_path": str(audit_path.resolve()),
        "manifest_path": str(manifest_path.resolve()),
        "quotas": quotas,
        "selection": selection_audit,
        "supplement_shape": audit["supplement_shape"],
        "final_shape": audit["final_shape"],
        "final_phishing_shape": audit["final_phishing_shape"],
        "split": split_manifest,
        "warnings": audit["warnings"],
    }
    _write_json(audit_path, audit)
    _write_json(metadata_path, metadata)
    _write_json(manifest_path, split_manifest)
    return metadata


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build verified legitimate supplement and leakage-free split"
    )
    parser.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    parser.add_argument(
        "--baseline-metadata", type=Path, default=DEFAULT_BASELINE_METADATA
    )
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY)
    parser.add_argument("--providers", type=Path, default=DEFAULT_PROVIDERS)
    parser.add_argument("--raw", type=Path, default=DEFAULT_PHIUSIIL)
    parser.add_argument("--supplement-output", type=Path, default=DEFAULT_SUPPLEMENT)
    parser.add_argument("--final-output", type=Path, default=DEFAULT_FINAL)
    parser.add_argument("--metadata", type=Path, default=DEFAULT_METADATA)
    parser.add_argument("--audit", type=Path, default=DEFAULT_AUDIT)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--allowlist", type=Path, default=DEFAULT_ALLOWLIST)
    parser.add_argument(
        "--candidate-csv", type=Path, action="append", default=[]
    )
    parser.add_argument("--allowlist-csv", type=Path, default=None)
    parser.add_argument("--official-login-csv", type=Path, default=None)
    parser.add_argument("--target-supplement", type=int, default=TARGET_SUPPLEMENT)
    parser.add_argument("--old-root-keep", type=int, default=OLD_ROOT_KEEP)
    parser.add_argument("--expected-rows", type=int, default=110_666)
    parser.add_argument("--expected-legit", type=int, default=55_333)
    parser.add_argument("--expected-phish", type=int, default=55_333)
    args = parser.parse_args(argv)

    metadata = run_supplementation(
        baseline_path=args.baseline,
        baseline_metadata_path=args.baseline_metadata,
        policy_path=args.policy,
        provider_path=args.providers,
        raw_path=args.raw,
        supplement_path=args.supplement_output,
        final_path=args.final_output,
        metadata_path=args.metadata,
        audit_path=args.audit,
        manifest_path=args.manifest,
        allowlist_path=args.allowlist,
        candidate_csvs=args.candidate_csv,
        allowlist_csv=args.allowlist_csv,
        official_login_csv=args.official_login_csv,
        target_supplement=args.target_supplement,
        old_root_keep=args.old_root_keep,
        expected_rows=args.expected_rows,
        expected_legit=args.expected_legit,
        expected_phish=args.expected_phish,
    )
    counts = metadata["final_counts"]
    split = metadata["split"]["counts"]
    print(
        f"Supplement: {metadata['supplement_rows']} / {metadata['target_supplement']} "
        f"(shortfall {metadata['supplement_shortfall']})"
    )
    print(
        f"Final dataset: {counts['legitimate']} legitimate + {counts['phishing']} "
        f"phishing = {counts['total']} rows"
    )
    for name in ("train", "calibration", "test"):
        item = split[name]
        print(
            f"{name}: {item['rows']} rows, legit={item['legitimate']}, "
            f"phish={item['phishing']}, both_labels={item['both_labels']}"
        )
    print(f"Saved supplement to {args.supplement_output}")
    print(f"Saved final dataset to {args.final_output}")
    print(f"Saved metadata to {args.metadata}")
    print(f"Saved audit to {args.audit}")
    print(f"Saved split manifest to {args.manifest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
