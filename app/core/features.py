"""URL feature extraction.

Feature extraction is deliberately independent from model training. Both the
training pipeline and the live detector call :func:`analyze_url` so the exact
same logic is used everywhere.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl

from app.core.constants import (
    BRAND_DOMAINS,
    EXECUTABLE_EXTENSIONS,
    FEATURE_NAMES,
    SENSITIVE_QUERY_KEYS,
    SUSPICIOUS_KEYWORDS,
    SUSPICIOUS_TLDS,
    URL_SHORTENERS,
)
from app.core.url_validator import NormalizedURL, normalize_url

_SPECIAL_CHARS = frozenset("!$&'()*+,;=@[]{}|\\^~%")
_PERCENT_SEQUENCE_RE = re.compile(r"%[0-9a-fA-F]{2}")
_LEET_TRANSLATION = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
    }
)


@dataclass(frozen=True)
class URLAnalysis:
    """Validated URL plus derived indicators used for explanations."""

    normalized: NormalizedURL
    features: dict[str, float]
    keyword_hits: tuple[str, ...]
    brand_hits: tuple[str, ...]
    suspicious_tld: str | None
    shortener: str | None
    sensitive_query_keys: tuple[str, ...]
    executable_extension: str | None

    @property
    def url(self) -> str:
        return self.normalized.url

    @property
    def hostname(self) -> str:
        return self.normalized.hostname


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return round(entropy, 6)


def _keyword_pattern(keyword: str) -> re.Pattern[str]:
    return re.compile(
        rf"(?<![a-z0-9]){re.escape(keyword)}(?![a-z0-9])", re.IGNORECASE
    )


def _find_keywords(text: str) -> tuple[str, ...]:
    lowered = text.lower()
    leet = lowered.translate(_LEET_TRANSLATION)
    hits: list[str] = []
    for keyword in SUSPICIOUS_KEYWORDS:
        pattern = _keyword_pattern(keyword)
        if pattern.search(lowered) or pattern.search(leet):
            hits.append(keyword)
    return tuple(hits)


def _find_brands(hostname: str, path: str, query: str, domain: str) -> tuple[str, ...]:
    text = f"{hostname}/{path}?{query}".lower()
    hits: list[str] = []
    for brand, official_domains in BRAND_DOMAINS.items():
        if not _keyword_pattern(brand).search(text):
            continue
        if domain not in official_domains:
            hits.append(brand)
    return tuple(hits)


def _find_suspicious_tld(hostname: str, tld: str, is_ip: bool) -> str | None:
    if is_ip or not tld:
        return None
    if tld.lower() in SUSPICIOUS_TLDS:
        return tld.lower()
    return None


def _find_shortener(hostname: str) -> str | None:
    host = hostname.lower()
    for shortener in URL_SHORTENERS:
        if host == shortener or host.endswith(f".{shortener}"):
            return shortener
    return None


def _find_executable_extension(path: str) -> str | None:
    last_segment = path.rsplit("/", 1)[-1]
    if "." not in last_segment:
        return None
    extension = last_segment.rsplit(".", 1)[-1].lower()
    if extension in EXECUTABLE_EXTENSIONS:
        return extension
    return None


def _sensitive_query_keys(query: str) -> tuple[str, ...]:
    keys: list[str] = []
    for key, _value in parse_qsl(query, keep_blank_values=True):
        lowered = key.lower()
        if lowered in SENSITIVE_QUERY_KEYS and lowered not in keys:
            keys.append(lowered)
    return tuple(keys)


def analyze_url(raw: str, max_length: int = 2048) -> URLAnalysis:
    """Validate a URL and compute its full analysis object."""

    normalized = normalize_url(raw, max_length=max_length)
    url = normalized.url
    hostname = normalized.hostname
    path = normalized.path
    query = normalized.query
    domain = normalized.registrable_domain

    keyword_hits = _find_keywords(f"{hostname}/{path}?{query}")
    brand_hits = _find_brands(hostname, path, query, domain)
    suspicious_tld = _find_suspicious_tld(hostname, normalized.tld, normalized.is_ip)
    shortener = _find_shortener(hostname)
    sensitive_keys = _sensitive_query_keys(query)
    executable_extension = _find_executable_extension(path)

    labels = [label for label in hostname.split(".") if label]
    if normalized.is_ip:
        subdomain_count = 0
    else:
        domain_labels = [label for label in domain.split(".") if label]
        subdomain_count = max(0, len(labels) - len(domain_labels))

    length = max(1, len(url))
    digit_count = sum(ch.isdigit() for ch in url)
    letter_count = sum(ch.isalpha() for ch in url)
    special_count = sum(ch in _SPECIAL_CHARS for ch in url)
    encoded_count = len(_PERCENT_SEQUENCE_RE.findall(url))
    query_params = parse_qsl(query, keep_blank_values=True)

    features: dict[str, float] = {
        "url_length": float(len(url)),
        "hostname_length": float(len(hostname)),
        "path_length": float(len(path)),
        "query_length": float(len(query)),
        "num_subdomains": float(subdomain_count),
        "num_dots": float(url.count(".")),
        "num_hyphens": float(url.count("-")),
        "num_hyphens_host": float(hostname.count("-")),
        "num_underscores": float(url.count("_")),
        "num_slashes": float(url.count("/")),
        "num_digits": float(digit_count),
        "num_digits_host": float(sum(ch.isdigit() for ch in hostname)),
        "num_special_chars": float(special_count),
        "digit_ratio": float(digit_count / length),
        "letter_ratio": float(letter_count / length),
        "has_ip_address": float(normalized.is_ip),
        "has_https": float(normalized.scheme == "https"),
        "num_suspicious_keywords": float(len(keyword_hits)),
        "has_at_symbol": float("@" in normalized.original),
        "has_double_slash_path": float("//" in path),
        "num_query_params": float(len(query_params)),
        "num_sensitive_query_params": float(len(sensitive_keys)),
        "has_encoded_chars": float("%" in url),
        "encoded_char_ratio": float(encoded_count / length),
        "has_suspicious_tld": float(suspicious_tld is not None),
        "is_shortener": float(shortener is not None),
        "has_punycode": float(
            any(label.startswith("xn--") for label in labels)
        ),
        "has_unicode_host": float(normalized.had_unicode_host),
        "has_port": float(normalized.port is not None),
        "unusual_port": float(
            normalized.port is not None and normalized.port not in (80, 443)
        ),
        "path_depth": float(len([segment for segment in path.split("/") if segment])),
        "has_executable_extension": float(executable_extension is not None),
        "hostname_entropy": _shannon_entropy(hostname),
        "url_entropy": _shannon_entropy(url),
        "longest_host_token": float(max((len(label) for label in labels), default=0)),
        "brand_impersonation": float(bool(brand_hits)),
        "tld_length": float(len(normalized.tld)),
        "is_private_host": float(normalized.is_private),
    }

    ordered_features = {name: features[name] for name in FEATURE_NAMES}

    return URLAnalysis(
        normalized=normalized,
        features=ordered_features,
        keyword_hits=keyword_hits,
        brand_hits=brand_hits,
        suspicious_tld=suspicious_tld,
        shortener=shortener,
        sensitive_query_keys=sensitive_keys,
        executable_extension=executable_extension,
    )


def extract_features(raw: str, max_length: int = 2048) -> dict[str, float]:
    """Return the numeric feature dictionary for a URL string."""

    return analyze_url(raw, max_length=max_length).features


def extract_feature_vector(raw: str, max_length: int = 2048) -> list[float]:
    """Return features in the stable model order (zeros for invalid URLs)."""

    try:
        analysis = analyze_url(raw, max_length=max_length)
    except Exception:
        return [0.0] * len(FEATURE_NAMES)
    return [analysis.features[name] for name in FEATURE_NAMES]
