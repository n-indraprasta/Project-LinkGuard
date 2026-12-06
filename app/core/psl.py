"""Offline Public Suffix List resolver.

The snapshot in ``app/core/data/public_suffix_list.dat`` is the official
Public Suffix List (ICANN + PRIVATE sections) from publicsuffix.org. Both
sections are loaded because private suffixes such as ``web.app`` and
``duckdns.org`` must be treated as suffixes for domain grouping.
"""

from __future__ import annotations

import ipaddress
import unicodedata
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

PSL_SOURCE_URL = "https://publicsuffix.org/list/public_suffix_list.dat"
PSL_PATH = Path(__file__).resolve().parent / "data" / "public_suffix_list.dat"
_DOT_TRANSLATION = str.maketrans(
    {"\u3002": ".", "\uff0e": ".", "\uff61": "."}
)


@dataclass(frozen=True)
class PSLSnapshot:
    version: str
    commit: str
    exact: frozenset[str]
    wildcard: frozenset[str]
    exception: frozenset[str]
    rule_count: int
    source: str = PSL_SOURCE_URL
    path: str = str(PSL_PATH)

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "commit": self.commit,
            "rule_count": self.rule_count,
            "source": self.source,
            "path": self.path,
        }


def _normalize_rule(rule: str) -> str:
    value = unicodedata.normalize("NFKC", rule).translate(_DOT_TRANSLATION)
    value = value.strip().strip(".").lower()
    if not value:
        return ""
    try:
        return value.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return value


def _normalize_host(host: str) -> str:
    value = unicodedata.normalize("NFKC", str(host)).translate(_DOT_TRANSLATION)
    value = value.strip().strip(".").lower()
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    if not value or ":" in value:
        return value
    try:
        return value.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return value


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


@lru_cache(maxsize=2)
def load_psl(path: Path = PSL_PATH) -> PSLSnapshot:
    """Load and cache the PSL snapshot from disk."""

    exact: set[str] = set()
    wildcard: set[str] = set()
    exception: set[str] = set()
    version = "unknown"
    commit = "unknown"

    with Path(path).open("r", encoding="utf-8") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line:
                continue
            if line.startswith("//"):
                if line.startswith("// VERSION:"):
                    version = line.split(":", 1)[1].strip()
                elif line.startswith("// COMMIT:"):
                    commit = line.split(":", 1)[1].strip()
                continue

            if line.startswith("!"):
                rule = _normalize_rule(line[1:])
                if rule:
                    exception.add(rule)
            elif line.startswith("*."):
                rule = _normalize_rule(line[2:])
                if rule:
                    wildcard.add(rule)
            else:
                rule = _normalize_rule(line)
                if rule:
                    exact.add(rule)

    return PSLSnapshot(
        version=version,
        commit=commit,
        exact=frozenset(exact),
        wildcard=frozenset(wildcard),
        exception=frozenset(exception),
        rule_count=len(exact) + len(wildcard) + len(exception),
    )


@lru_cache(maxsize=8192)
def public_suffix(host: str) -> str | None:
    """Return the public suffix for a host, or None for empty/IP hosts."""

    normalized = _normalize_host(host)
    if not normalized or _is_ip(normalized):
        return None

    snapshot = load_psl()
    labels = normalized.split(".")
    label_count = len(labels)

    exception_match = ""
    for index in range(label_count):
        candidate = ".".join(labels[index:])
        if candidate in snapshot.exception and len(candidate) > len(exception_match):
            exception_match = candidate
    if exception_match:
        public_labels = exception_match.split(".")[1:]
        return ".".join(public_labels) if public_labels else exception_match

    best = ""
    best_labels = 0
    for index in range(label_count):
        candidate = ".".join(labels[index:])
        candidate_labels = label_count - index
        if candidate in snapshot.exact and candidate_labels >= best_labels:
            best = candidate
            best_labels = candidate_labels
        if index < label_count - 1:
            wildcard_base = ".".join(labels[index + 1 :])
            if wildcard_base in snapshot.wildcard and candidate_labels > best_labels:
                best = candidate
                best_labels = candidate_labels

    return best or labels[-1]


@lru_cache(maxsize=8192)
def registrable_domain(host: str) -> str | None:
    """Return eTLD+1, or None when the host is an IP/public suffix."""

    normalized = _normalize_host(host)
    if not normalized or _is_ip(normalized):
        return None

    suffix = public_suffix(normalized)
    if not suffix:
        return None

    labels = normalized.split(".")
    suffix_labels = suffix.split(".")
    if len(labels) <= len(suffix_labels):
        return None
    # eTLD+1 = the public suffix plus one label above it (the registrant's
    # domain). If the host *is* the public suffix, there is nothing to
    # register, so return None. Without this +1, registrable_domain would
    # wrongly return the public suffix itself.
    return ".".join(labels[-(len(suffix_labels) + 1) :])


def is_public_suffix(host: str) -> bool:
    """Return True when the host itself is a public suffix."""

    normalized = _normalize_host(host)
    return bool(normalized) and public_suffix(normalized) == normalized


def snapshot_info() -> dict[str, Any]:
    """Return PSL snapshot provenance for diagnostics."""

    return load_psl().to_dict()
