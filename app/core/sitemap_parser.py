"""Local XML sitemap parser (Option C - no remote fetching).

Strict read-only parser. Input is an explicit local XML sitemap file path
only. Output is in-memory structured records with provenance, distributed
across three separate collections: entries, duplicates, rejected_entries.

Security controls:
- Symlink/reparse-point rejection (best-effort; Windows junctions noted).
- Binary bounded reads (64 KiB chunks); maximum accepted body 10 MiB.
- Strict UTF-8-only: reject BOM, NUL bytes, invalid UTF-8, DOCTYPE, malformed
  XML.
- ElementTree parsing with a 10,000 <url> entry cap; whole file rejected on
  overflow; partial results discarded on overflow/malformed XML.

Side effects:
- Reads only the explicitly supplied local file.
- Never writes files.
- Never opens or fetches URLs.
- Never performs DNS, sockets, HTTP, or subprocess operations.
- Never modifies datasets, models, backups, configs, or pipeline files.

No new dependencies: reuses app.core.url_validator and app.core.psl.
"""

from __future__ import annotations

import codecs
import os
import stat
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from app.core.psl import registrable_domain as psl_registrable_domain
from app.core.url_validator import (
    NormalizedURL,
    URLValidationError,
    ValidationResult,
    validate_url,
)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
# Maximum accepted XML body size: exactly 10 MiB = 10,485,760 bytes.
MAX_BODY = 10_485_760
# Read buffer, 64 KiB per chunk.
READ_CHUNK = 64 * 1024
# Maximum accepted <url> elements per sitemap (0-based: 0..9999 allowed).
ENTRY_LIMIT = 10_000

# ---------------------------------------------------------------------------
# Error codes
# ---------------------------------------------------------------------------
ERROR_FILE_NOT_FOUND = "file_not_found"
ERROR_FILE_TOO_LARGE = "file_too_large"
ERROR_NOT_REGULAR_FILE = "not_regular_file"
ERROR_SYMLINK_OR_REPARSE = "symlink_or_reparse"
ERROR_ENCODING_NOT_UTF8 = "encoding_not_utf8"
ERROR_NUL_BYTE = "nul_byte"
ERROR_INVALID_UTF8 = "invalid_utf8"
ERROR_DOCTYPE_NOT_ALLOWED = "dtd_not_allowed"
ERROR_MALFORMED_XML = "malformed_xml"
ERROR_ENTRY_COUNT_EXCEEDED = "entry_count_exceeded"
ERROR_MISSING_LOC = "missing_loc"
ERROR_EMPTY_LOC = "empty_loc"
ERROR_SCHEME_INFERRED = "scheme_inferred"
ERROR_USERINFO_REJECTED = "userinfo_rejected"
ERROR_INVALID_IP = "invalid_ip"

SOURCE_TYPE = "local_file"


@dataclass(frozen=True)
class EntryRecord:
    url: str
    domain: Optional[str]
    entry_index: int
    source_file: str
    source_type: str
    parsed_at: str
    validation_status: str = "unverified"


@dataclass(frozen=True)
class DuplicateRecord:
    url: str
    entry_index: int
    duplicate_of_entry_index: int
    source_file: str
    source_path: str


@dataclass(frozen=True)
class RejectedEntry:
    entry_index: int
    url: str
    error_code: str
    validation_status: str = "rejected"
    domain: Optional[str] = None


@dataclass
class SitemapParseResult:
    entries: List[EntryRecord] = field(default_factory=list)
    duplicates: List[DuplicateRecord] = field(default_factory=list)
    rejected_entries: List[RejectedEntry] = field(default_factory=list)
    error_code: Optional[str] = None
    error_message: Optional[str] = None
    source_file: str = ""
    source_type: str = SOURCE_TYPE
    parsed_at: str = ""
    source_path: str = ""


# ---------------------------------------------------------------------------
# XML helpers
# ---------------------------------------------------------------------------
def _local_name(tag: object) -> str:
    """Return the local name of an element tag, stripping any namespace."""
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


# ---------------------------------------------------------------------------
# Bounded file reading
# ---------------------------------------------------------------------------
def _read_bounded_file(path: str) -> Tuple[Optional[bytes], str]:
    """Read up to MAX_BODY bytes from *path*.

    Returns (bytes, error_code). On success bytes <= MAX_BODY. If the stream
    exceeds the cap, bytes is None and error_code is ERROR_FILE_TOO_LARGE.
    Memory use is bounded by MAX_BODY + 64 KiB.
    """
    chunks: List[bytes] = []
    total = 0
    try:
        with open(path, "rb") as fh:
            while True:
                remaining = MAX_BODY - total
                if remaining <= 0:
                    # Cap reached; probe one byte to distinguish exact-EOF
                    # (accept) from overflow (reject) without unbounded
                    # reads.
                    extra = fh.read(1)
                    if extra:
                        return None, ERROR_FILE_TOO_LARGE
                    break
                chunk = fh.read(min(READ_CHUNK, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
    except OSError:
        return None, ERROR_FILE_NOT_FOUND
    return b"".join(chunks), ""


def _error_result(
    error_code: str,
    message: str,
    source_file: str,
    source_path: str,
) -> SitemapParseResult:
    """Build a file-level error result (with empty collections)."""
    return SitemapParseResult(
        error_code=error_code,
        error_message=message,
        source_file=source_file,
        source_type=SOURCE_TYPE,
        parsed_at=datetime.now(timezone.utc).isoformat(),
        source_path=source_path,
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def parse_sitemap(file_path: str) -> SitemapParseResult:
    """Parse a local XML sitemap file.

    Args:
        file_path: Explicit local path to the sitemap.

    Returns:
        SitemapParseResult. On file-level errors the three collections are
        empty and error_code/error_message are set.
    """
    path = Path(file_path)
    source_file = path.name
    source_path = str(path)
    result = SitemapParseResult(source_file=source_file, source_path=source_path)

    # --- File input safety ---
    if not path.exists():
        result.error_code = ERROR_FILE_NOT_FOUND
        result.error_message = f"Sitemap file not found: {file_path}"
        return result

    if os.path.islink(path):
        result.error_code = ERROR_SYMLINK_OR_REPARSE
        result.error_message = f"Symbolic link rejected: {file_path}"
        return result

    # Pre-open stat + post-open fstat identity comparison (best-effort).
    try:
        st_pre = path.stat()
    except OSError:
        result.error_code = ERROR_NOT_REGULAR_FILE
        result.error_message = f"Unreadable file: {file_path}"
        return result

    if not stat.S_ISREG(st_pre.st_mode):
        result.error_code = ERROR_NOT_REGULAR_FILE
        result.error_message = (
            f"Not a regular file (directory or device): {file_path}"
        )
        return result

    raw_bytes: Optional[bytes] = None
    try:
        fd = os.open(str(path), os.O_RDONLY)
        try:
            st_post = os.fstat(fd)
            if (st_pre.st_dev, st_pre.st_ino) != (st_post.st_dev, st_post.st_ino):
                # Identity changed between stat and open: race with a replaced
                # file. Best-effort only; not a race-free guarantee on any
                # platform, and Windows junctions are not fully covered.
                result.error_code = ERROR_SYMLINK_OR_REPARSE
                result.error_message = (
                    f"File identity changed during open: {file_path}"
                )
                return result
        finally:
            os.close(fd)
        raw_bytes, error_code = _read_bounded_file(str(path))
        if error_code:
            result.error_code = error_code
            result.error_message = (
                f"Sitemap exceeds {MAX_BODY} bytes (10,485,760): {file_path}"
            )
            return result
    except OSError:
        result.error_code = ERROR_FILE_NOT_FOUND
        result.error_message = f"Cannot open file: {file_path}"
        return result

    if raw_bytes is None:
        return result

    # --- XML security and encoding gates (before ElementTree parsing) ---
    if raw_bytes.startswith(codecs.BOM_UTF8):
        result.error_code = ERROR_ENCODING_NOT_UTF8
        result.error_message = "UTF-8 BOM rejected"
        return result

    if b"\x00" in raw_bytes:
        result.error_code = ERROR_NUL_BYTE
        result.error_message = "NUL byte rejected"
        return result

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        result.error_code = ERROR_INVALID_UTF8
        result.error_message = "Invalid UTF-8"
        return result

    if b"<!doctype" in raw_bytes.lower():
        return _error_result(
            ERROR_DOCTYPE_NOT_ALLOWED,
            "DOCTYPE rejected (entity/XML security)",
            source_file,
            source_path,
        )

    # --- XML parse and entry enumeration ---
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        result.error_code = ERROR_MALFORMED_XML
        result.error_message = f"Malformed XML: {exc}"
        return result

    root_tag = _local_name(root.tag)
    if root_tag not in ("urlset", "sitemapindex"):
        result.error_code = ERROR_MALFORMED_XML
        result.error_message = f"Unsupported root element: {root_tag}"
        return result

    entries_list: List[EntryRecord] = []
    duplicates_list: List[DuplicateRecord] = []
    rejected_list: List[RejectedEntry] = []

    seen: Dict[str, int] = {}  # normalized URL -> first entry_index
    parsed_at = datetime.now(timezone.utc).isoformat()
    result = replace(result, parsed_at=parsed_at)

    entry_index = 0
    for el in root.iter():
        if _local_name(el.tag) != "url":
            continue
        if entry_index >= ENTRY_LIMIT:
            # Entry 10,001 exists: reject the entire file, discard partials.
            result.error_code = ERROR_ENTRY_COUNT_EXCEEDED
            result.error_message = (
                f"Sitemap has more than {ENTRY_LIMIT} <url> elements"
            )
            result.entries = []
            result.duplicates = []
            result.rejected_entries = []
            return result

        # Locate the first <loc> child by local name (handles standard
        # sitemap namespaces). Multiple <loc> elements use only the first.
        loc_elems = [
            child for child in el if _local_name(child.tag) == "loc"
        ]
        if not loc_elems:
            rejected_list.append(
                RejectedEntry(
                    entry_index=entry_index,
                    url="",
                    error_code=ERROR_MISSING_LOC,
                    validation_status="rejected",
                )
            )
            entry_index += 1
            continue

        loc_value = (loc_elems[0].text or "").strip()
        if not loc_value:
            rejected_list.append(
                RejectedEntry(
                    entry_index=entry_index,
                    url="",
                    error_code=ERROR_EMPTY_LOC,
                    validation_status="rejected",
                )
            )
            entry_index += 1
            continue

        # Validate the <loc> value. validate_url returns ValidationResult;
        # unsupported schemes / malformed URLs yield valid=False.
        try:
            validation = validate_url(loc_value, max_length=2048)
        except URLValidationError:
            validation = ValidationResult(
                valid=False,
                error="Invalid URL",
                error_code="invalid_url",
            )

        if not validation.valid:
            rejected_list.append(
                RejectedEntry(
                    entry_index=entry_index,
                    url=loc_value,
                    error_code=validation.error_code or ERROR_INVALID_IP,
                    validation_status="rejected",
                    domain=(
                        psl_registrable_domain(validation.url.hostname)
                        if validation.url
                        else None
                    ),
                )
            )
            entry_index += 1
            continue

        normalized_url: NormalizedURL = validation.url

        # Contract: reject scheme-less / relative URLs (do not infer HTTPS).
        if normalized_url.scheme_inferred:
            rejected_list.append(
                RejectedEntry(
                    entry_index=entry_index,
                    url=loc_value,
                    error_code=ERROR_SCHEME_INFERRED,
                    validation_status="rejected",
                    domain=psl_registrable_domain(normalized_url.hostname),
                )
            )
            entry_index += 1
            continue

        # Contract: reject userinfo.
        if normalized_url.had_userinfo:
            rejected_list.append(
                RejectedEntry(
                    entry_index=entry_index,
                    url=loc_value,
                    error_code=ERROR_USERINFO_REJECTED,
                    validation_status="rejected",
                    domain=psl_registrable_domain(normalized_url.hostname),
                )
            )
            entry_index += 1
            continue

        # Contract: reject private / reserved / loopback / link-local /
        # multicast / blocked IP literals. Public IP literals are accepted
        # unverified (never labelled legitimate); IPv6 behaviour is delegated
        # to the existing validator (no new support added here).
        if normalized_url.is_ip and normalized_url.is_private:
            rejected_list.append(
                RejectedEntry(
                    entry_index=entry_index,
                    url=loc_value,
                    error_code=ERROR_INVALID_IP,
                    validation_status="rejected",
                    domain=psl_registrable_domain(normalized_url.hostname),
                )
            )
            entry_index += 1
            continue

        # Accepted unique URL.
        if normalized_url.url in seen:
            duplicates_list.append(
                DuplicateRecord(
                    url=normalized_url.url,
                    entry_index=entry_index,
                    duplicate_of_entry_index=seen[normalized_url.url],
                    source_file=path.name,
                    source_path=file_path,
                )
            )
        else:
            seen[normalized_url.url] = entry_index
            entries_list.append(
                EntryRecord(
                    url=normalized_url.url,
                    domain=psl_registrable_domain(normalized_url.hostname),
                    entry_index=entry_index,
                    source_file=path.name,
                    source_type=SOURCE_TYPE,
                    parsed_at=parsed_at,
                )
            )
        entry_index += 1

    result = replace(result, entries=entries_list)
    result = replace(result, duplicates=duplicates_list)
    result = replace(result, rejected_entries=rejected_list)
    return result
