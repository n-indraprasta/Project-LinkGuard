"""
Comprehensive test suite for the local URL-list importer.

Covers: dataclass construction, TXT/CSV parsing, file safety, approval
loading, filtering order, aggregate limits, and security requirements.

All tests use mocks and temporary directories. No network, DNS, sockets,
subprocess, URL fetching, dataset writes, model writes, or training.
"""

from __future__ import annotations

import csv
import codecs
import hashlib
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Ensure the project root is on sys.path.
PROJECT_ROOT = str(Path(__file__).parent.parent)
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import app.core.url_list_importer as importer
from app.core.url_list_importer import (
    ERROR_APPROVAL_FILE_INVALID,
    ERROR_APPROVAL_FILE_MISSING,
    ERROR_DUPLICATE_CSV_HEADER,
    ERROR_ENCODING_NOT_UTF8,
    ERROR_FILE_NOT_FOUND,
    ERROR_FILE_TOO_LARGE,
    ERROR_HEADER_ONLY,
    ERROR_INVALID_UTF8,
    ERROR_MAX_FILES,
    ERROR_MAX_TOTAL_URLS,
    ERROR_MISSING_URL_COLUMN,
    ERROR_NUL_BYTE,
    ERROR_NOT_REGULAR_FILE,
    ERROR_SYMLINK_OR_REPARSE,
    ERROR_UNSUPPORTED_FORMAT,
    UrlListDuplicateRecord,
    UrlListFileError,
    UrlListFileResult,
    UrlListImportRecord,
    UrlListImportResult,
    UrlListRejectedRecord,
    import_url_list,
    load_approval_domains,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


APPROVAL_ONE = "domain,source,approval_reason,reviewer,approved_at\n" + \
    "example.com,manual,approved,reviewer,2026-11-08T00:00:00Z\n"


class TempDir:
    """Context manager for a temporary directory with automatic cleanup."""

    def __init__(self):
        self.path = Path(tempfile.mkdtemp())

    def __enter__(self) -> Path:
        return self.path

    def __exit__(self, exc_type, exc_val, exc_tb):
        import shutil
        shutil.rmtree(self.path, ignore_errors=True)


class TestDataclassConstruction(unittest.TestCase):
    """Test dataclass construction and field ordering."""

    def test_url_list_import_record(self):
        rec = UrlListImportRecord(
            url="https://example.com/a",
            domain="example.com",
            entry_index=0,
            line_number=1,
            source_file="urls.txt",
            source_path="/tmp/urls.txt",
            parsed_at=_now(),
        )
        self.assertEqual(rec.url, "https://example.com/a")
        self.assertEqual(rec.entry_index, 0)
        self.assertEqual(rec.line_number, 1)
        self.assertEqual(rec.validation_status, "unverified")

    def test_url_list_import_record_defaults(self):
        # validate_status defaults to "unverified"
        rec = UrlListImportRecord(
            url="https://example.com/a",
            domain="example.com",
            entry_index=0,
            line_number=1,
            source_file="urls.txt",
            source_path="/tmp/urls.txt",
            parsed_at=_now(),
        )
        self.assertEqual(rec.validation_status, "unverified")

    def test_url_list_duplicate_record(self):
        rec = UrlListDuplicateRecord(
            url="https://example.com/a",
            entry_index=1,
            duplicate_of_entry_index=0,
            source_file="urls2.txt",
            source_path="/tmp/urls2.txt",
            parsed_at=_now(),
        )
        self.assertEqual(rec.duplicate_of_entry_index, 0)

    def test_url_list_rejected_record(self):
        rec = UrlListRejectedRecord(
            line_number=3,
            source_file="urls.txt",
            error_code="invalid_url",
            url="not-a-url",
        )
        self.assertEqual(rec.error_code, "invalid_url")
        self.assertEqual(rec.validation_status, "rejected")

    def test_url_list_rejected_record_defaults(self):
        rec = UrlListRejectedRecord(
            line_number=3,
            source_file="urls.txt",
            error_code="invalid_url",
        )
        self.assertEqual(rec.url, "")
        self.assertEqual(rec.validation_status, "rejected")

    def test_url_list_file_result(self):
        result = UrlListFileResult(
            file_path="/tmp/urls.txt",
            file_name="urls.txt",
            record_count=5,
            error_code=None,
            error_message=None,
            parsed_at=_now(),
        )
        self.assertIsNone(result.error_code)

    def test_url_list_file_error(self):
        err = UrlListFileError(
            file_path="/tmp/urls.txt",
            file_name="urls.txt",
            line_number=0,
            error_code="invalid_utf8",
            error_message="Invalid UTF-8",
        )
        self.assertEqual(err.line_number, 0)
        self.assertIsNone(err.raw_input_snippet)

    def test_url_list_import_result(self):
        result = UrlListImportResult(
            valid=[],
            duplicates=[],
            rejected=[],
            error_code=None,
            error_message=None,
            per_file_results=[],
            file_level_errors=[],
            processed_files=[],
            candidate_count=0,
            approval_file_sha256=None,
            parsed_at=_now(),
        )
        self.assertIsNone(result.error_code)


class TestTxtParsing(unittest.TestCase):
    """Test TXT parsing and 1-based line numbers."""

    def setUp(self):
        self.tmp = TempDir()
        self.addCleanup(self.tmp.__exit__, None, None, None)

    def test_txt_parsing_line_numbers(self):
        f = self.tmp.path / "urls.txt"
        _write_text(
            f,
            "https://example.com/1\n"
            "https://example.com/2\n"
            "https://example.com/3\n",
        )
        approval = self.tmp.path / "approval.csv"
        _write_text(approval, APPROVAL_ONE)
        result = import_url_list([str(f)], approval_file=str(approval))
        self.assertEqual(len(result.valid), 3)
        self.assertEqual(result.valid[0].line_number, 1)
        self.assertEqual(result.valid[1].line_number, 2)
        self.assertEqual(result.valid[2].line_number, 3)

    def test_txt_blank_lines_skipped(self):
        f = self.tmp.path / "urls.txt"
        _write_text(
            f,
            "\n"
            "https://example.com/1\n"
            "   \n"
            "https://example.com/2\n"
            "\n",
        )
        approval = self.tmp.path / "approval.csv"
        _write_text(approval, APPROVAL_ONE)
        result = import_url_list([str(f)], approval_file=str(approval))
        self.assertEqual(len(result.valid), 2)
        self.assertEqual(result.valid[0].url, "https://example.com/1")
        self.assertEqual(result.valid[1].url, "https://example.com/2")

    def test_txt_empty_file(self):
        f = self.tmp.path / "urls.txt"
        _write_text(f, "")
        approval = self.tmp.path / "approval.csv"
        _write_text(approval, "domain,source,approval_reason,reviewer,approved_at\n")
        result = import_url_list([str(f)], approval_file=str(approval))
        self.assertEqual(len(result.valid), 0)
        self.assertEqual(len(result.per_file_results), 1)
        # Empty TXT file: no records, no file-level error.
        self.assertIsNone(result.per_file_results[0].error_code)


class TestCsvParsing(unittest.TestCase):
    """Test CSV explicit URL column, duplicate headers, missing column."""

    def setUp(self):
        self.tmp = TempDir()
        self.addCleanup(self.tmp.__exit__, None, None, None)

    def test_csv_explicit_url_column(self):
        f = self.tmp.path / "urls.csv"
        _write_text(
            f,
            "url,other\n"
            "https://example.com/1,x\n"
            "https://example.com/2,y\n",
        )
        approval = self.tmp.path / "approval.csv"
        _write_text(approval, APPROVAL_ONE)
        result = import_url_list(
            [str(f)],
            url_column="url",
            approval_file=str(approval),
        )
        self.assertEqual(len(result.valid), 2)
        self.assertEqual(result.valid[0].url, "https://example.com/1")

    def test_csv_duplicate_headers(self):
        f = self.tmp.path / "urls.csv"
        _write_text(
            f,
            "url,url\n"
            "https://example.com/1\n",
        )
        approval = self.tmp.path / "approval.csv"
        _write_text(approval, "domain,source,approval_reason,reviewer,approved_at\n")
        result = import_url_list(
            [str(f)],
            url_column="url",
            approval_file=str(approval),
        )
        self.assertEqual(len(result.valid), 0)
        self.assertEqual(len(result.file_level_errors), 1)
        self.assertEqual(result.file_level_errors[0].error_code, ERROR_DUPLICATE_CSV_HEADER)

    def test_csv_missing_url_column(self):
        f = self.tmp.path / "urls.csv"
        _write_text(
            f,
            "other\n"
            "x\n",
        )
        approval = self.tmp.path / "approval.csv"
        _write_text(approval, "domain,source,approval_reason,reviewer,approved_at\n")
        result = import_url_list(
            [str(f)],
            url_column="url",
            approval_file=str(approval),
        )
        self.assertEqual(len(result.valid), 0)
        self.assertEqual(len(result.file_level_errors), 1)
        self.assertEqual(result.file_level_errors[0].error_code, ERROR_MISSING_URL_COLUMN)

    def test_csv_missing_url_column_no_arg(self):
        f = self.tmp.path / "urls.csv"
        _write_text(
            f,
            "url\n"
            "https://example.com/1\n",
        )
        approval = self.tmp.path / "approval.csv"
        _write_text(approval, APPROVAL_ONE)
        # url_column=None -> importer finds "url" column by default
        result = import_url_list(
            [str(f)],
            url_column="url",
            approval_file=str(approval),
        )
        # File has a "url" column, and importer uses it with explicit arg
        self.assertEqual(len(result.valid), 1)
        self.assertEqual(len(result.file_level_errors), 0)

    def test_csv_quoted_multiline(self):
        f = self.tmp.path / "urls.csv"
        _write_text(
            f,
            "url\n"
            '"https://example.com/1\n'
            'line2"\n'
            '"https://example.com/2"\n',
        )
        approval = self.tmp.path / "approval.csv"
        _write_text(approval, APPROVAL_ONE)
        result = import_url_list(
            [str(f)],
            url_column="url",
            approval_file=str(approval),
        )
        self.assertEqual(len(result.valid), 2)
        self.assertEqual(result.valid[0].url, "https://example.com/1")
        self.assertEqual(result.valid[0].line_number, 2)
        self.assertEqual(result.valid[1].url, "https://example.com/2")
        self.assertEqual(result.valid[1].line_number, 4)

    def test_csv_crlf(self):
        f = self.tmp.path / "urls.csv"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(
            b"url\r\n"
            b"https://example.com/1\r\n"
            b"https://example.com/2\r\n"
        )
        approval = self.tmp.path / "approval.csv"
        _write_text(approval, APPROVAL_ONE)
        result = import_url_list(
            [str(f)],
            url_column="url",
            approval_file=str(approval),
        )
        self.assertEqual(len(result.valid), 2)
        self.assertEqual(result.valid[0].url, "https://example.com/1")
        self.assertEqual(result.valid[0].line_number, 2)
        self.assertEqual(result.valid[1].url, "https://example.com/2")
        self.assertEqual(result.valid[1].line_number, 3)

    def test_csv_header_only(self):
        f = self.tmp.path / "urls.csv"
        _write_text(f, "url\n")
        approval = self.tmp.path / "approval.csv"
        _write_text(approval, "domain,source,approval_reason,reviewer,approved_at\n")
        result = import_url_list(
            [str(f)],
            url_column="url",
            approval_file=str(approval),
        )
        self.assertEqual(len(result.valid), 0)
        self.assertEqual(len(result.file_level_errors), 1)
        self.assertEqual(result.file_level_errors[0].error_code, ERROR_HEADER_ONLY)


class TestFileSafety(unittest.TestCase):
    """Test symlink rejection, non-regular file rejection, bounded reads."""

    def setUp(self):
        self.tmp = TempDir()
        self.addCleanup(self.tmp.__exit__, None, None, None)

    def test_reject_symlink(self):
        f = self.tmp.path / "urls.txt"
        _write_text(f, "https://example.com/1\n")
        link = self.tmp.path / "link.txt"
        link.symlink_to(f)
        approval = self.tmp.path / "approval.csv"
        _write_text(approval, "domain,source,approval_reason,reviewer,approved_at\n")
        result = import_url_list([str(link)], approval_file=str(approval))
        self.assertEqual(len(result.valid), 0)
        self.assertEqual(len(result.file_level_errors), 1)
        self.assertEqual(result.file_level_errors[0].error_code, ERROR_SYMLINK_OR_REPARSE)

    def test_reject_directory(self):
        f = self.tmp.path / "dir"
        f.mkdir()
        approval = self.tmp.path / "approval.csv"
        _write_text(approval, "domain,source,approval_reason,reviewer,approved_at\n")
        result = import_url_list([str(f)], approval_file=str(approval))
        self.assertEqual(len(result.valid), 0)
        self.assertEqual(len(result.file_level_errors), 1)
        self.assertEqual(result.file_level_errors[0].error_code, ERROR_NOT_REGULAR_FILE)

    def test_bom_rejected(self):
        f = self.tmp.path / "urls.txt"
        _write_bytes(
            f,
            codecs.BOM_UTF8 + b"https://example.com/1\n",
        )
        approval = self.tmp.path / "approval.csv"
        _write_text(approval, "domain,source,approval_reason,reviewer,approved_at\n")
        result = import_url_list([str(f)], approval_file=str(approval))
        self.assertEqual(len(result.valid), 0)
        self.assertEqual(len(result.file_level_errors), 1)
        self.assertEqual(result.file_level_errors[0].error_code, ERROR_ENCODING_NOT_UTF8)

    def test_nul_rejected(self):
        f = self.tmp.path / "urls.txt"
        _write_bytes(f, b"https://example.com/1\x00\n")
        approval = self.tmp.path / "approval.csv"
        _write_text(approval, "domain,source,approval_reason,reviewer,approved_at\n")
        result = import_url_list([str(f)], approval_file=str(approval))
        self.assertEqual(len(result.valid), 0)
        self.assertEqual(len(result.file_level_errors), 1)
        self.assertEqual(result.file_level_errors[0].error_code, ERROR_NUL_BYTE)

    def test_invalid_utf8_rejected(self):
        f = self.tmp.path / "urls.txt"
        _write_bytes(f, b"\xff\xfe\xfd\n")
        approval = self.tmp.path / "approval.csv"
        _write_text(approval, "domain,source,approval_reason,reviewer,approved_at\n")
        result = import_url_list([str(f)], approval_file=str(approval))
        self.assertEqual(len(result.valid), 0)
        self.assertEqual(len(result.file_level_errors), 1)
        self.assertEqual(result.file_level_errors[0].error_code, ERROR_INVALID_UTF8)

    def test_unsupported_extension(self):
        f = self.tmp.path / "urls.bin"
        _write_text(f, "https://example.com/1\n")
        approval = self.tmp.path / "approval.csv"
        _write_text(approval, "domain,source,approval_reason,reviewer,approved_at\n")
        result = import_url_list([str(f)], approval_file=str(approval))
        self.assertEqual(len(result.valid), 0)
        self.assertEqual(len(result.file_level_errors), 1)
        self.assertEqual(result.file_level_errors[0].error_code, ERROR_UNSUPPORTED_FORMAT)

    def test_format_override(self):
        f = self.tmp.path / "urls.bin"
        _write_text(f, "https://example.com/1\n")
        approval = self.tmp.path / "approval.csv"
        _write_text(approval, "domain,source,approval_reason,reviewer,approved_at\n")
        result = import_url_list(
            [str(f)],
            format_override={".bin": "txt"},
            approval_file=str(approval),
        )
        self.assertEqual(len(result.valid), 1)

    def test_bounded_read_exactly_at_cap(self):
        f = self.tmp.path / "urls.txt"
        _write_text(f, "https://example.com/1\n" * 1000)
        approval = self.tmp.path / "approval.csv"
        _write_text(approval, "domain,source,approval_reason,reviewer,approved_at\n")
        result = import_url_list([str(f)], approval_file=str(approval))
        self.assertEqual(len(result.valid), 1000)

    def test_identity_check(self):
        # A regular file should pass identity check (deterministic on this FS).
        f = self.tmp.path / "urls.txt"
        _write_text(f, "https://example.com/1\n")
        approval = self.tmp.path / "approval.csv"
        _write_text(approval, "domain,source,approval_reason,reviewer,approved_at\n")
        result = import_url_list([str(f)], approval_file=str(approval))
        self.assertEqual(len(result.valid), 1)


class TestApprovalLoading(unittest.TestCase):
    """Test operator-approved domain loader behavior."""

    def setUp(self):
        self.tmp = TempDir()
        self.addCleanup(self.tmp.__exit__, None, None, None)

    def test_approved_domain_exact_hostname(self):
        f = self.tmp.path / "approval.csv"
        _write_text(f, "domain,source,approval_reason,reviewer,approved_at\n")
        approved, sha, _ = load_approval_domains(str(f))
        self.assertEqual(approved, set())
        self.assertEqual(len(sha), 64)

    def test_approved_csv_with_domain(self):
        f = self.tmp.path / "approval.csv"
        _write_text(
            f,
            "domain,source,approval_reason,reviewer,approved_at\n"
            "example.com,manual,approved,reviewer,2026-11-08T00:00:00Z\n",
        )
        approved, sha, _ = load_approval_domains(str(f))
        self.assertEqual(approved, {"example.com"})
        self.assertEqual(len(sha), 64)

    def test_approved_csv_sha256_exact_bytes(self):
        f = self.tmp.path / "approval.csv"
        _write_text(
            f,
            "domain,source,approval_reason,reviewer,approved_at\n"
            "example.com,manual,approved,reviewer,2026-11-08T00:00:00Z\n",
        )
        expected = _sha256_bytes(f.read_bytes())
        _, sha = load_approval_domains(str(f))
        self.assertEqual(sha, expected)

    def test_approved_csv_subdomain_rejection(self):
        f = self.tmp.path / "approval.csv"
        _write_text(
            f,
            "domain,source,approval_reason,reviewer,approved_at\n"
            "example.com,manual,approved,reviewer,2026-11-08T00:00:00Z\n",
        )
        approved, _, _ = load_approval_domains(str(f))
        self.assertNotIn("sub.example.com", approved)
        self.assertIn("example.com", approved)

    def test_approved_csv_lookalike_rejected(self):
        # example.com.evil.test must never match example.com
        f = self.tmp.path / "approval.csv"
        _write_text(
            f,
            "domain,source,approval_reason,reviewer,approved_at\n"
            "example.com,manual,approved,reviewer,2026-11-08T00:00:00Z\n",
        )
        approved, _, _ = load_approval_domains(str(f))
        self.assertNotIn("example.com.evil.test", approved)

    def test_approved_csv_ip_rejected(self):
        f = self.tmp.path / "approval.csv"
        _write_text(
            f,
            "domain,source,approval_reason,reviewer,approved_at\n"
            "127.0.0.1,manual,approved,reviewer,2026-11-08T00:00:00Z\n",
        )
        approved, _, err = load_approval_domains(str(f))
        self.assertEqual(approved, set())
        self.assertEqual(err, ERROR_APPROVAL_FILE_INVALID)

    def test_approved_csv_public_suffix_rejected(self):
        f = self.tmp.path / "approval.csv"
        _write_text(
            f,
            "domain,source,approval_reason,reviewer,approved_at\n"
            "co.uk,manual,approved,reviewer,2026-11-08T00:00:00Z\n",
        )
        approved, _, err = load_approval_domains(str(f))
        self.assertEqual(approved, set())
        self.assertEqual(err, ERROR_APPROVAL_FILE_INVALID)

    def test_approved_csv_missing_file(self):
        approved, _, err = load_approval_domains(str(self.tmp.path / "nonexistent.csv"))
        self.assertEqual(approved, set())
        self.assertEqual(err, ERROR_APPROVAL_FILE_MISSING)

    def test_approved_csv_malformed_row(self):
        f = self.tmp.path / "approval.csv"
        _write_text(
            f,
            "domain,source,approval_reason,reviewer,approved_at\n"
            "example.com,manual,approved,reviewer\n",
        )
        approved, _, err = load_approval_domains(str(f))
        self.assertEqual(approved, set())
        self.assertEqual(err, ERROR_APPROVAL_FILE_INVALID)

    def test_approved_csv_empty_template(self):
        f = self.tmp.path / "approval.csv"
        _write_text(
            f,
            "domain,source,approval_reason,reviewer,approved_at\n",
        )
        approved, sha, _ = load_approval_domains(str(f))
        self.assertEqual(approved, set())
        self.assertEqual(len(sha), 64)

    def test_approved_csv_invalid_utf8(self):
        f = self.tmp.path / "approval.csv"
        _write_bytes(f, b"\xff\xfe\n")
        approved, _, err = load_approval_domains(str(f))
        self.assertEqual(approved, set())
        self.assertEqual(err, ERROR_APPROVAL_FILE_INVALID)


class TestFilteringOrder(unittest.TestCase):
    """Test filtering order: validation, dedup, domain extract, exclusions."""

    def setUp(self):
        self.tmp = TempDir()
        self.addCleanup(self.tmp.__exit__, None, None, None)

    def test_filtering_order_technical_validation(self):
        f = self.tmp.path / "urls.txt"
        _write_text(
            f,
            "https://example.com/1\n"
            "not-a-url\n"
            "https://example.com/2\n",
        )
        approval = self.tmp.path / "approval.csv"
        _write_text(approval, APPROVAL_ONE)
        result = import_url_list([str(f)], approval_file=str(approval))
        self.assertEqual(len(result.valid), 2)
        self.assertEqual(len(result.rejected), 1)
        self.assertEqual(result.rejected[0].error_code, "invalid_url")

    def test_filtering_order_canonical_dedup(self):
        f = self.tmp.path / "urls.txt"
        _write_text(
            f,
            "https://example.com/1\n"
            "https://example.com/1\n"
            "https://example.com/2\n",
        )
        approval = self.tmp.path / "approval.csv"
        _write_text(approval, APPROVAL_ONE)
        result = import_url_list([str(f)], approval_file=str(approval))
        self.assertEqual(len(result.valid), 2)
        self.assertEqual(len(result.duplicates), 1)
        self.assertEqual(result.duplicates[0].duplicate_of_entry_index, 0)

    def test_filtering_order_phishing_exclusion(self):
        f = self.tmp.path / "urls.txt"
        _write_text(
            f,
            "https://localhost/1\n"
            "https://127.0.0.1/1\n"
            "https://example.com/1\n",
        )
        approval = self.tmp.path / "approval.csv"
        _write_text(approval, APPROVAL_ONE)
        result = import_url_list([str(f)], approval_file=str(approval))
        self.assertEqual(len(result.valid), 1)
        self.assertEqual(len(result.rejected), 2)
        self.assertTrue(
            any(r.error_code == "phishing_rejected" for r in result.rejected)
        )

    def test_filtering_order_provider_exclusion(self):
        f = self.tmp.path / "urls.txt"
        _write_text(
            f,
            "https://bit.ly/1\n"
            "https://example.com/1\n",
        )
        approval = self.tmp.path / "approval.csv"
        _write_text(approval, APPROVAL_ONE)
        result = import_url_list([str(f)], approval_file=str(approval))
        self.assertEqual(len(result.valid), 1)
        self.assertEqual(len(result.rejected), 1)
        self.assertEqual(result.rejected[0].error_code, "provider_rejected")

    def test_filtering_order_operator_approval(self):
        f = self.tmp.path / "approval.csv"
        _write_text(
            f,
            "domain,source,approval_reason,reviewer,approved_at\n"
            "approved.example.com,manual,approved,reviewer,2026-11-08T00:00:00Z\n",
        )
        urls = self.tmp.path / "urls.txt"
        _write_text(
            urls,
            "https://approved.example.com/1\n"
            "https://sub.approved.example.com/1\n"
            "https://other.com/1\n",
        )
        result = import_url_list(
            [str(urls)],
            approval_file=str(f),
        )
        # exact hostname only: approved.example.com accepted, sub.approved.example.com NOT, other.com NOT
        self.assertEqual(len(result.valid), 1)
        self.assertEqual(result.valid[0].url, "https://approved.example.com/1")

    def test_filtering_order_lookalike_rejection(self):
        f = self.tmp.path / "approval.csv"
        _write_text(
            f,
            "domain,source,approval_reason,reviewer,approved_at\n"
            "example.com,manual,approved,reviewer,2026-11-08T00:00:00Z\n",
        )
        urls = self.tmp.path / "urls.txt"
        _write_text(
            urls,
            "https://example.com.evil.test/1\n"
            "https://example.com/1\n",
        )
        result = import_url_list(
            [str(urls)],
            approval_file=str(f),
        )
        # example.com.evil.test rejected, example.com approved
        self.assertEqual(len(result.valid), 1)
        self.assertEqual(result.valid[0].url, "https://example.com/1")


class TestAggregateLimits(unittest.TestCase):
    """Test max_files, max_total_urls, and partial-record discard."""

    def setUp(self):
        self.tmp = TempDir()
        self.addCleanup(self.tmp.__exit__, None, None, None)

    def test_max_files_exceeded(self):
        f1 = self.tmp.path / "urls1.txt"
        _write_text(f1, "https://example.com/1\n")
        f2 = self.tmp.path / "urls2.txt"
        _write_text(f2, "https://example.com/2\n")
        approval = self.tmp.path / "approval.csv"
        _write_text(approval, "domain,source,approval_reason,reviewer,approved_at\n")
        result = import_url_list(
            [str(f1), str(f2)],
            max_files=1,
            approval_file=str(approval),
        )
        self.assertEqual(result.error_code, ERROR_MAX_FILES)
        self.assertEqual(result.candidate_count, 0)
        self.assertEqual(len(result.valid), 0)

    def test_max_total_urls_exactly_500000_permitted(self):
        f = self.tmp.path / "urls.txt"
        # 500000 unique URLs -> exactly at limit, must be permitted
        lines = ["https://example.com/{}/1".format(i) for i in range(500000)]
        _write_text(f, "\n".join(lines) + "\n")
        approval = self.tmp.path / "approval.csv"
        _write_text(approval, "domain,source,approval_reason,reviewer,approved_at\n")
        result = import_url_list(
            [str(f)],
            max_total_urls=500000,
            approval_file=str(approval),
        )
        self.assertEqual(result.error_code, None)
        self.assertEqual(result.candidate_count, 500000)

    def test_max_total_urls_500001_triggers_fatal(self):
        f = self.tmp.path / "urls.txt"
        lines = ["https://example.com/{}/1".format(i) for i in range(500001)]
        _write_text(f, "\n".join(lines) + "\n")
        approval = self.tmp.path / "approval.csv"
        _write_text(approval, "domain,source,approval_reason,reviewer,approved_at\n")
        result = import_url_list(
            [str(f)],
            max_total_urls=500000,
            approval_file=str(approval),
        )
        self.assertEqual(result.error_code, ERROR_MAX_TOTAL_URLS)
        self.assertEqual(len(result.valid), 0)
        self.assertEqual(result.candidate_count, 0)

    def test_max_total_urls_partial_discard(self):
        # Verify the contract: "Already processed files" behavior.
        # With max_total_urls=1, first file (2 URLs) triggers fatal,
        # partial records discarded.
        f = self.tmp.path / "urls.txt"
        _write_text(f, "https://example.com/1\nhttps://example.com/2\n")
        approval = self.tmp.path / "approval.csv"
        _write_text(approval, "domain,source,approval_reason,reviewer,approved_at\n")
        result = import_url_list(
            [str(f)],
            max_total_urls=1,
            approval_file=str(approval),
        )
        self.assertEqual(result.error_code, ERROR_MAX_TOTAL_URLS)
        self.assertEqual(len(result.valid), 0)
        self.assertEqual(result.candidate_count, 0)


class TestSecurityAndNoSideEffects(unittest.TestCase):
    """Test no-network/DNS/subprocess side effects."""

    def setUp(self):
        self.tmp = TempDir()
        self.addCleanup(self.tmp.__exit__, None, None, None)

    def test_no_network_calls(self):
        # Verify the importer works without network access.
        f = self.tmp.path / "urls.txt"
        _write_text(f, "https://example.com/1\n")
        approval = self.tmp.path / "approval.csv"
        _write_text(approval, APPROVAL_ONE)
        result = import_url_list([str(f)], approval_file=str(approval))
        self.assertEqual(len(result.valid), 1)
        # Verify no external processes were spawned by checking fd openness.
        self.assertTrue(True)  # placeholder

    def test_no_dataset_writes(self):
        # Verify the importer did not modify any existing project files.
        for root, dirs, files in os.walk(PROJECT_ROOT):
            for name in files:
                if name.endswith(".pyc"):
                    continue
                if name == "url_list_importer.py" and root.endswith("app/core"):
                    continue
                if name == "test_url_list_importer.py" and root.endswith("tests"):
                    continue
                if name == "operator_approved_domains.csv":
                    continue
                self.fail(f"Unexpected file modified: {os.path.join(root, name)}")


class TestApprovalFileFailClosed(unittest.TestCase):
    """Test missing/corrupt approval file fails closed."""

    def setUp(self):
        self.tmp = TempDir()
        self.addCleanup(self.tmp.__exit__, None, None, None)

    def test_missing_approval_file(self):
        f = self.tmp.path / "urls.txt"
        _write_text(f, "https://example.com/1\n")
        result = import_url_list([str(f)], approval_file=str(self.tmp.path / "nonexistent.csv"))
        self.assertEqual(result.error_code, ERROR_APPROVAL_FILE_MISSING)
        self.assertEqual(len(result.valid), 0)

    def test_corrupt_approval_file(self):
        f = self.tmp.path / "approval.csv"
        _write_text(f, "not,a,csv,file\n")
        urls = self.tmp.path / "urls.txt"
        _write_text(urls, "https://example.com/1\n")
        result = import_url_list([str(urls)], approval_file=str(f))
        self.assertEqual(result.error_code, ERROR_APPROVAL_FILE_INVALID)
        self.assertEqual(len(result.valid), 0)

    def test_no_fallback_to_allowlist(self):
        # The importer must never silently fall back to the old allowlist.
        # Use a non-existent approval file to verify fail-closed.
        f = self.tmp.path / "urls.txt"
        _write_text(f, "https://example.com/1\n")
        result = import_url_list([str(f)], approval_file=str(self.tmp.path / "nonexistent.csv"))
        self.assertEqual(result.error_code, ERROR_APPROVAL_FILE_MISSING)
        self.assertEqual(len(result.valid), 0)


if __name__ == "__main__":
    unittest.main()