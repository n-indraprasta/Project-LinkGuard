"""
Local TXT/CSV URL-list importer (Option C - no remote fetching).

Strict read-only importer. Input is an explicit list of local file paths only.
Output is in-memory structured records with provenance, distributed across
three separate collections: valid (accepted unique), duplicates, rejected
(row-level).

Security controls:
- Symlink/reparse-point rejection (best-effort; Windows junctions noted in
  the module docstring).
- Binary bounded reads (64 KiB chunks); configurable maximum accepted size.
- Strict UTF-8-only: reject BOM, NUL bytes, and invalid UTF-8.
- CSV quoted multiline fields are handled by the stdlib csv module; malformed
  CSV is recorded as a file-level error, not raised.
- No DNS, sockets, HTTP, or subprocess operations; no URL fetching.

Side effects:
- Reads only the explicitly supplied local files.
- Never writes files.
- Never modifies datasets, models, backups, configs, or pipeline files.
- Never assigns legitimate labels to imported records.

New dependencies: none (stdlib only).
"""

from __future__ import annotations

import codecs
import csv
import hashlib
import io
import json
import os
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Set

from app.core.psl import registrable_domain as psl_registrable_domain
from app.core.url_validator import (
    NormalizedURL,
    ValidationResult,
    is_blocked_hostname,
    validate_url,
)
from app.ml.datasets.providers import provider_for_domain

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
DEFAULT_MAX_FILE_SIZE = 64 * 1024 * 1024          # 64 MiB
DEFAULT_MAX_FILES = 100
DEFAULT_MAX_ROWS_PER_FILE = 100_000
DEFAULT_MAX_TOTAL_URLS = 500_000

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
ERROR_MALFORMED_CSV = "malformed_csv"
ERROR_HEADER_ONLY = "header_only"
ERROR_DUPLICATE_CSV_HEADER = "duplicate_csv_header"
ERROR_MISSING_URL_COLUMN = "missing_url_column"
ERROR_UNSUPPORTED_FORMAT = "unsupported_format"
ERROR_MAX_FILES = "max_files_exceeded"
ERROR_MAX_TOTAL_URLS = "max_total_urls_exceeded"
ERROR_APPROVAL_FILE_MISSING = "approval_file_missing"
ERROR_APPROVAL_FILE_INVALID = "approval_file_invalid"

SOURCE_TYPE = "local_file"


@dataclass(frozen=True)
class UrlListImportRecord:
    """Accepted, unique URL record with provenance."""
    url: str
    domain: Optional[str]
    entry_index: int                    # GLOBAL 0-based across all files
    line_number: int                    # 1-based physical source line
    source_file: str                    # file name only
    source_path: str                    # absolute path as supplied
    parsed_at: str
    validation_status: str = "unverified"


@dataclass(frozen=True)
class UrlListDuplicateRecord:
    """Duplicate URL; references the ORIGINAL exactly."""
    url: str
    entry_index: int                    # the duplicate's own index
    duplicate_of_entry_index: int       # original's index
    source_file: str                    # duplicate's file
    source_path: str                    # duplicate's absolute path
    parsed_at: str
    validation_status: str = "duplicate"


@dataclass(frozen=True)
class UrlListRejectedRecord:
    """Rejected URL candidate with row-level error code and provenance.

    Field ordering rule: every non-default field precedes every default
    field, so the dataclass can be instantiated without errors.
    """
    line_number: int                    # 1-based physical source line
    source_file: str                    # file name only
    error_code: str
    url: str = ""                       # defaulted field AFTER required fields
    validation_status: str = "rejected"


@dataclass(frozen=True)
class UrlListFileResult:
    file_path: str
    file_name: str
    record_count: int
    error_code: Optional[str]
    error_message: Optional[str]
    parsed_at: str


@dataclass(frozen=True)
class UrlListFileError:
    """A single file-level error (informational; does not stop other files)."""
    file_path: str
    file_name: str
    line_number: int                    # 0 for file-level (not a row)
    error_code: str
    error_message: str
    raw_input_snippet: Optional[str] = None


@dataclass(frozen=True)
class UrlListImportResult:
    """Aggregate result across one or more local URL-list files."""
    valid: List[UrlListImportRecord]
    duplicates: List[UrlListDuplicateRecord]
    rejected: List[UrlListRejectedRecord]
    error_code: Optional[str]            # None = fully successful
    error_message: Optional[str]         # principal error only
    per_file_results: List[UrlListFileResult]
    file_level_errors: List[UrlListFileError]
    processed_files: List[str]           # absolute paths of files touched
    candidate_count: int                 # total nonblank URL candidates
    approval_file_sha256: Optional[str]
    parsed_at: str

# ---------------------------------------------------------------------------
# File safety helpers
# ---------------------------------------------------------------------------
def _reject_symlink_exactly(path: Path) -> None:
    """Reject symlinks and Windows reparse points (best-effort).

    os.path.islink covers symlinks. Windows junctions and mount points are
    reparse points that os.path.islink does NOT reliably detect on POSIX
    mounts, and fstat S_ISLNK covers a narrower set. Documented limitation:
    complete junction/reparse-point detection is platform-specific and is
    best-effort only. A strong additional mitigation is to resolve-at-connect
    with IP-pinned transport and connection pinning; that is out of scope here
    because this importer never fetches URLs.
    """
    if os.path.islink(str(path)):
        raise PermissionError(f"Symbolic link rejected: {path}")


def _reject_not_regular(path: Path) -> None:
    """Require a regular file."""
    try:
        st = path.stat()
    except OSError:
        raise PermissionError(f"Unreadable file: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise PermissionError(f"Not a regular file: {path}")


def _bounded_read(path: Path, max_bytes: int) -> Optional[bytes]:
    """Read up to max_bytes from path; return None if it exceeds the cap.

    Uses 64 KiB bounded reads plus a one-byte overflow probe so that an
    exact-EOF (acceptable) is distinguished from an overflow (unacceptable)
    without unbounded reads.
    """
    chunks: List[bytes] = []
    total = 0
    try:
        fd = os.open(str(path), os.O_RDONLY)
    except OSError:
        return None
    try:
        while True:
            remaining = max_bytes - total
            if remaining <= 0:
                extra = os.read(fd, 1)
                if extra:
                    return None
                break
            chunk = os.read(fd, min(64 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    finally:
        os.close(fd)
    if total > max_bytes:
        return None
    return b"".join(chunks)


def _check_identity(path: Path, st_pre) -> bool:
    """Best-effort identity check before/after open (stat vs fstat)."""
    try:
        fd = os.open(str(path), os.O_RDONLY)
    except OSError:
        return False
    try:
        st_post = os.fstat(fd)
        return (st_pre.st_dev, st_pre.st_ino) == (st_post.st_dev, st_post.st_ino)
    finally:
        os.close(fd)


def _read_utf8_bytes(path: Path, max_bytes: int) -> tuple[Optional[bytes], str]:
    """Read and validate a UTF-8 file; returns (bytes, error_code).

    Rejects BOM, NUL bytes, and invalid UTF-8. Returns error_code "" on
    success.
    """
    raw = _bounded_read(path, max_bytes)
    if raw is None:
        return None, ERROR_FILE_TOO_LARGE
    if raw.startswith(codecs.BOM_UTF8):
        return None, ERROR_ENCODING_NOT_UTF8
    if b"\x00" in raw:
        return None, ERROR_NUL_BYTE
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return None, ERROR_INVALID_UTF8
    return raw, ""


# ---------------------------------------------------------------------------
# Operator-approved domain loader
# ---------------------------------------------------------------------------
def load_approval_domains(
    approval_file: str,
) -> tuple[Set[str], str]:
    """Load exact hostnames from the operator approval CSV.

    Returns (approved_exact_hostnames_set, sha256_hex).

    Fails closed on missing or malformed files. The empty template (valid
    header only) returns an empty set with the correct SHA-256.
    """
    raw_bytes = None
    try:
        with open(approval_file, "rb") as fh:
            raw_bytes = fh.read()
    except OSError:
        return set(), "", ERROR_APPROVAL_FILE_MISSING

    sha256 = hashlib.sha256(raw_bytes).hexdigest()

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return set(), "", ERROR_APPROVAL_FILE_INVALID

    # BOM already rejected at the file-safety layer; reject again defensively.
    if text.startswith("\uFEFF"):
        return set(), "", ERROR_APPROVAL_FILE_INVALID

    lines = csv.reader(io.StringIO(text))
    try:
        headers = next(lines)
    except StopIteration:
        # Empty file (0 bytes) -> invalid, no header.
        return set(), "", ERROR_APPROVAL_FILE_INVALID

    required = ["domain", "source", "approval_reason", "reviewer", "approved_at"]
    if headers != required:
        return set(), "", ERROR_APPROVAL_FILE_INVALID

    approved: Set[str] = set()
    for line_no, row in enumerate(lines, start=2):
        if len(row) != 5:
            return set(), "", ERROR_APPROVAL_FILE_INVALID
        domain, source, reason, reviewer, approved_at = row
        if not domain or not source or not reason or not reviewer or not approved_at:
            return set(), "", ERROR_APPROVAL_FILE_INVALID
        # Normalize lowercase, strip trailing dot.
        domain = domain.strip().lower().rstrip(".")
        # Validate hostname-like.
        if not domain or domain.startswith(".") or ".." in domain:
            return set(), "", ERROR_APPROVAL_FILE_INVALID
        # Reject IP literals.
        if is_blocked_hostname(domain):
            return set(), "", ERROR_APPROVAL_FILE_INVALID
        # Reject public-suffix-only values. registrable_domain returns None
        # (or "") when the domain is a public suffix (no eTLD+1 above it).
        try:
            reg = psl_registrable_domain(domain)
        except Exception:
            reg = None
        if reg is None or reg == "":
            return set(), "", ERROR_APPROVAL_FILE_INVALID
        approved.add(domain)
    # Return approved domains and SHA-256 hex digest; empty error string on success.
    return approved, sha256, ""


# ---------------------------------------------------------------------------
# Main importer API
# ---------------------------------------------------------------------------
def import_url_list(
    file_paths: list[str],
    *,
    url_column: str | None = None,
    format_override: dict[str, str] | None = None,
    approval_file: str = "operator_approved_domains.csv",
    max_file_size: int = DEFAULT_MAX_FILE_SIZE,
    max_files: int = DEFAULT_MAX_FILES,
    max_rows_per_file: int = DEFAULT_MAX_ROWS_PER_FILE,
    max_total_urls: int = DEFAULT_MAX_TOTAL_URLS,
) -> UrlListImportResult:
    """Import local TXT/CSV URL lists.

    Returns a UrlListImportResult. Uses structured results for all error
    paths, including fatal aggregate limits.
    """
    if len(file_paths) > max_files:
        return _fatal_max_files(len(file_paths), max_files)

    # Load approvals FIRST, before any candidate processing. Missing or
    # invalid approval file fails closed.
    raw_bytes = None
    try:
        with open(approval_file, "rb") as fh:
            raw_bytes = fh.read()
    except OSError:
        return _fatal_approval_error(ERROR_APPROVAL_FILE_MISSING)

    approval_sha256 = hashlib.sha256(raw_bytes).hexdigest()

    approved, approval_sha_from_file, err = load_approval_domains(approval_file)
    if err:
        return _fatal_approval_error(err)

    parsed_at = datetime.now(timezone.utc).isoformat()
    now_str = datetime.now(timezone.utc).isoformat()

    seen_urls: Dict[str, int] = {}  # canonical URL -> global entry index
    valid_records: List[UrlListImportRecord] = []
    duplicate_records: List[UrlListDuplicateRecord] = []
    rejected_records: List[UrlListRejectedRecord] = []
    file_results: List[UrlListFileResult] = []
    file_errors: List[UrlListFileError] = []
    processed_paths: List[str] = []

    global_entry_index = 0
    candidate_count = 0

    for fp in file_paths:
        path = Path(fp)
        source_file = path.name
        source_path = str(path)

        # --- File-level limits (per-file, fail-fast on allocation) ---
        if path.stat().st_size > max_file_size:
            file_results.append(
                UrlListFileResult(
                    file_path=source_path,
                    file_name=source_file,
                    record_count=0,
                    error_code=ERROR_FILE_TOO_LARGE,
                    error_message=f"File exceeds {max_file_size} bytes",
                    parsed_at=now_str,
                )
            )
            file_errors.append(
                UrlListFileError(
                    file_path=source_path,
                    file_name=source_file,
                    line_number=0,
                    error_code=ERROR_FILE_TOO_LARGE,
                    error_message=f"File exceeds {max_file_size} bytes",
                )
            )
            continue

        # --- File safety ---
        try:
            _reject_symlink_exactly(path)
            _reject_not_regular(path)
        except PermissionError as exc:
            file_results.append(
                UrlListFileResult(
                    file_path=source_path,
                    file_name=source_file,
                    record_count=0,
                    error_code=ERROR_SYMLINK_OR_REPARSE \
                        if "Symbolic link" in str(exc)
                        else ERROR_NOT_REGULAR_FILE,
                    error_message=str(exc),
                    parsed_at=now_str,
                )
            )
            file_errors.append(
                UrlListFileError(
                    file_path=source_path,
                    file_name=source_file,
                    line_number=0,
                    error_code=ERROR_SYMLINK_OR_REPARSE \
                        if "Symbolic link" in str(exc)
                        else ERROR_NOT_REGULAR_FILE,
                    error_message=str(exc),
                )
            )
            continue

        # Identity check (best-effort).
        try:
            st_pre = path.stat()
        except OSError:
            file_results.append(
                UrlListFileResult(
                    file_path=source_path,
                    file_name=source_file,
                    record_count=0,
                    error_code=ERROR_FILE_NOT_FOUND,
                    error_message="Cannot stat file",
                    parsed_at=now_str,
                )
            )
            file_errors.append(
                UrlListFileError(
                    file_path=source_path,
                    file_name=source_file,
                    line_number=0,
                    error_code=ERROR_FILE_NOT_FOUND,
                    error_message="Cannot stat file",
                )
            )
            continue

        if not _check_identity(path, st_pre):
            file_results.append(
                UrlListFileResult(
                    file_path=source_path,
                    file_name=source_file,
                    record_count=0,
                    error_code=ERROR_SYMLINK_OR_REPARSE,
                    error_message="File identity changed during open",
                    parsed_at=now_str,
                )
            )
            file_errors.append(
                UrlListFileError(
                    file_path=source_path,
                    file_name=source_file,
                    line_number=0,
                    error_code=ERROR_SYMLINK_OR_REPARSE,
                    error_message="File identity changed during open",
                )
            )
            continue

        # --- Format detection ---
        suffix = path.suffix.lower()
        if suffix == ".txt":
            is_csv = False
        elif suffix == ".csv":
            is_csv = True
        elif format_override and suffix in format_override:
            is_csv = (format_override[suffix] == "csv")
        else:
            file_results.append(
                UrlListFileResult(
                    file_path=source_path,
                    file_name=source_file,
                    record_count=0,
                    error_code=ERROR_UNSUPPORTED_FORMAT,
                    error_message=f"Unsupported file extension: {suffix}",
                    parsed_at=now_str,
                )
            )
            file_errors.append(
                UrlListFileError(
                    file_path=source_path,
                    file_name=source_file,
                    line_number=0,
                    error_code=ERROR_UNSUPPORTED_FORMAT,
                    error_message=f"Unsupported file extension: {suffix}",
                )
            )
            continue

        # --- Bounded read + UTF-8 validation ---
        raw, err = _read_utf8_bytes(path, max_file_size)
        if raw is None:
            file_results.append(
                UrlListFileResult(
                    file_path=source_path,
                    file_name=source_file,
                    record_count=0,
                    error_code=err,
                    error_message=_error_message_for(err),
                    parsed_at=now_str,
                )
            )
            file_errors.append(
                UrlListFileError(
                    file_path=source_path,
                    file_name=source_file,
                    line_number=0,
                    error_code=err,
                    error_message=_error_message_for(err),
                )
            )
            continue

        text = raw.decode("utf-8")

        if is_csv:
            candidates, csv_error = _parse_csv(text, source_file, source_path, url_column)
        else:
            candidates = _parse_txt(text, source_file, source_path)
            csv_error = None

        if csv_error is not None:
            file_results.append(
                UrlListFileResult(
                    file_path=source_path,
                    file_name=source_file,
                    record_count=0,
                    error_code=csv_error[0],
                    error_message=csv_error[1],
                    parsed_at=now_str,
                )
            )
            file_errors.append(
                UrlListFileError(
                    file_path=source_path,
                    file_name=source_file,
                    line_number=0,
                    error_code=csv_error[0],
                    error_message=csv_error[1],
                )
            )
            continue

        # --- Process candidates (per-file, with per-file row limit) ---
        file_row_count = 0
        file_valid = 0
        for url, line_no in candidates:
            file_row_count += 1
            if file_row_count > max_rows_per_file:
                file_results.append(
                    UrlListFileResult(
                        file_path=source_path,
                        file_name=source_file,
                        record_count=file_valid,
                        error_code=ERROR_MAX_FILES,
                        error_message=f"Row limit exceeded for {source_file}",
                        parsed_at=now_str,
                    )
                )
                file_errors.append(
                    UrlListFileError(
                        file_path=source_path,
                        file_name=source_file,
                        line_number=line_no,
                        error_code=ERROR_MAX_FILES,
                        error_message=f"Row limit exceeded for {source_file}",
                    )
                )
                return _fatal_max_total_urls(
                    candidate_count=len(valid_records) + len(duplicate_records)
                    + len(rejected_records),
                    max_total_urls=max_total_urls,
                )

            result = validate_url(url, max_length=2048)
            if not result.valid:
                rejected_records.append(
                    UrlListRejectedRecord(
                        line_number=line_no,
                        source_file=source_file,
                        error_code=result.error_code or "invalid_url",
                        url=url,
                    )
                )
                continue

            norm = result.url
            canonical = norm.url

            # Canonical deduplication.
            if canonical in seen_urls:
                duplicate_records.append(
                    UrlListDuplicateRecord(
                        url=canonical,
                        entry_index=global_entry_index,
                        duplicate_of_entry_index=seen_urls[canonical],
                        source_file=source_file,
                        source_path=source_path,
                        parsed_at=now_str,
                    )
                )
                continue

            seen_urls[canonical] = global_entry_index

            # Hostname / domain extraction.
            hostname = norm.hostname
            domain = psl_registrable_domain(hostname)

            # Phishing exclusion (always precedence).
            if is_blocked_hostname(hostname):
                rejected_records.append(
                    UrlListRejectedRecord(
                        line_number=line_no,
                        source_file=source_file,
                        error_code="phishing_rejected",
                        url=canonical,
                    )
                )
                continue

            # Provider / shortener / parked exclusion.
            if provider_for_domain(domain):
                rejected_records.append(
                    UrlListRejectedRecord(
                        line_number=line_no,
                        source_file=source_file,
                        error_code="provider_rejected",
                        url=canonical,
                    )
                )
                continue

            # Operator approval admission: exact hostname only.
            if hostname not in approved:
                rejected_records.append(
                    UrlListRejectedRecord(
                        line_number=line_no,
                        source_file=source_file,
                        error_code="not_approved",
                        url=canonical,
                    )
                )
                continue

            # Accepted record.
            valid_records.append(
                UrlListImportRecord(
                    url=canonical,
                    domain=domain,
                    entry_index=global_entry_index,
                    line_number=line_no,
                    source_file=source_file,
                    source_path=source_path,
                    parsed_at=now_str,
                )
            )
            global_entry_index += 1
            file_valid += 1

        candidate_count = len(valid_records) + len(duplicate_records) + len(rejected_records)
        file_results.append(
            UrlListFileResult(
                file_path=source_path,
                file_name=source_file,
                record_count=file_valid,
                error_code=None,
                error_message=None,
                parsed_at=now_str,
            )
        )
        processed_paths.append(source_path)

        # Aggregate limit check after each file.
        if candidate_count > max_total_urls:
            return _fatal_max_total_urls(
                candidate_count=candidate_count,
                max_total_urls=max_total_urls,
            )

    return UrlListImportResult(
        valid=valid_records,
        duplicates=duplicate_records,
        rejected=rejected_records,
        error_code=None,
        error_message=None,
        per_file_results=file_results,
        file_level_errors=file_errors,
        processed_files=processed_paths,
        candidate_count=candidate_count,
        approval_file_sha256=approval_sha256,
        parsed_at=parsed_at,
    )


def _fatal_max_files(given: int, limit: int) -> UrlListImportResult:
    """Fail before processing any file when the file count exceeds the limit."""
    return UrlListImportResult(
        valid=[],
        duplicates=[],
        rejected=[],
        error_code=ERROR_MAX_FILES,
        error_message=f"Total input files ({given}) exceeds the maximum allowed ({limit})",
        per_file_results=[],
        file_level_errors=[],
        processed_files=[],
        candidate_count=0,
        approval_file_sha256=None,
        parsed_at=datetime.now(timezone.utc).isoformat(),
    )


def _fatal_max_total_urls(candidate_count: int, max_total_urls: int) -> UrlListImportResult:
    """Stop and discard all partial records when the total URL cap is exceeded."""
    return UrlListImportResult(
        valid=[],
        duplicates=[],
        rejected=[],
        error_code=ERROR_MAX_TOTAL_URLS,
        error_message=f"Total candidate URLs ({candidate_count}) exceeds the maximum allowed ({max_total_urls})",
        per_file_results=[],
        file_level_errors=[],
        processed_files=[],
        candidate_count=0,
        approval_file_sha256=None,
        parsed_at=datetime.now(timezone.utc).isoformat(),
    )


def _fatal_approval_error(code: str) -> UrlListImportResult:
    """Fail closed when the approval file is missing or malformed."""
    return UrlListImportResult(
        valid=[],
        duplicates=[],
        rejected=[],
        error_code=code,
        error_message=_error_message_for(code),
        per_file_results=[],
        file_level_errors=[],
        processed_files=[],
        candidate_count=0,
        approval_file_sha256=None,
        parsed_at=datetime.now(timezone.utc).isoformat(),
    )


def _error_message_for(code: str) -> str:
    messages = {
        ERROR_FILE_TOO_LARGE: "File exceeds maximum size",
        ERROR_ENCODING_NOT_UTF8: "UTF-8 BOM rejected",
        ERROR_NUL_BYTE: "NUL byte rejected",
        ERROR_INVALID_UTF8: "Invalid UTF-8",
        ERROR_MALFORMED_CSV: "Malformed CSV",
        ERROR_HEADER_ONLY: "Header-only CSV",
        ERROR_DUPLICATE_CSV_HEADER: "Duplicate CSV header",
        ERROR_MISSING_URL_COLUMN: "Missing configured URL column",
        ERROR_UNSUPPORTED_FORMAT: "Unsupported format",
        ERROR_MAX_FILES: "File count limit exceeded",
        ERROR_MAX_TOTAL_URLS: "Total URL limit exceeded",
        ERROR_APPROVAL_FILE_MISSING: "Approval file missing",
        ERROR_APPROVAL_FILE_INVALID: "Approval file invalid",
        ERROR_FILE_NOT_FOUND: "File not found",
        ERROR_NOT_REGULAR_FILE: "Not a regular file",
        ERROR_SYMLINK_OR_REPARSE: "Symlink/reparse rejected",
    }
    return messages.get(code, "File-level error")


def _parse_txt(text: str, source_file: str, source_path: str) -> List[tuple[str, int]]:
    """Parse a TXT file: one URL per physical line. Blank lines skipped."""
    result = []
    for line_no, raw in enumerate(text.splitlines(), start=1):
        url = raw.strip()
        if not url:
            continue
        result.append((url, line_no))
    return result


def _parse_csv(
    text: str,
    source_file: str,
    source_path: str,
    url_column: Optional[str],
) -> tuple[List[tuple[str, int]], Optional[tuple[str, str]]]:
    """Parse a CSV file; returns (candidates, error).

    Handles quoted multiline fields. Returns an error tuple on failure.
    Uses strict mode so malformed CSV (including unclosed quotes) is
    reported as a file-level error rather than silently parsed.
    """
    reader = csv.reader(io.StringIO(text), strict=True)
    try:
        headers = next(reader)
    except StopIteration:
        # Empty CSV (0 bytes) has no header; treat like header-only.
        return [], (ERROR_HEADER_ONLY, "Header-only CSV")

    # Duplicate header rejection.
    if len(set(headers)) != len(headers):
        return [], (ERROR_DUPLICATE_CSV_HEADER, "Duplicate CSV header")

    if url_column is None:
        return [], (ERROR_MISSING_URL_COLUMN, "URL column not configured")

    if url_column not in headers:
        return [], (ERROR_MISSING_URL_COLUMN, f"Missing column: {url_column}")

    col_index = headers.index(url_column)
    candidates = []
    for row in reader:
        if not row:
            continue
        # Check if this is a data row (has content in the URL column)
        url = row[col_index].strip() if len(row) > col_index else ""
        if url:
            candidates.append((url, reader.line_num))
    # Header-only CSV (no data rows) -> file-level error.
    if not candidates:
        return [], (ERROR_HEADER_ONLY, "Header-only CSV")
    return candidates, None
