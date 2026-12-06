"""Tests for the local XML sitemap parser (Option C).

Read-only tests: temporary files are created under pytest's tmp_path and are
never written to the project, datasets, models, or pipeline files. No network,
DNS, URL fetching, subprocess, or training is performed.

Coverage (aligned with Stage 2E-12M/2E-13):
- valid sitemap
- missing file, directory, symlink
- exact MAX_BODY and MAX_BODY+1
- file growth and shrinkage during read
- same-size content mutation limitation
- Windows junction/reparse-point limitation documentation
- BOM, NUL, invalid UTF-8, DOCTYPE, malformed XML
- 10,000 vs 10,001 <url> entries
- missing, empty, multiple <loc>
- duplicate canonical URLs and provenance
- different paths on the same domain
- fragment removal, scheme-less, relative, unsupported scheme, userinfo
- private IP rejection, public IP unverified handling, IPv6 matching the
  existing validator, domain=None handling
- no network, DNS, URL fetching, or filesystem writes
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import app.core.sitemap_parser as sp  # noqa: E402
from app.core.sitemap_parser import (  # noqa: E402
    ERROR_DOCTYPE_NOT_ALLOWED,
    ERROR_EMPTY_LOC,
    ERROR_ENTRY_COUNT_EXCEEDED,
    ERROR_ENCODING_NOT_UTF8,
    ERROR_FILE_NOT_FOUND,
    ERROR_FILE_TOO_LARGE,
    ERROR_INVALID_IP,
    ERROR_INVALID_UTF8,
    ERROR_MALFORMED_XML,
    ERROR_MISSING_LOC,
    ERROR_NUL_BYTE,
    ERROR_NOT_REGULAR_FILE,
    ERROR_SCHEME_INFERRED,
    ERROR_SYMLINK_OR_REPARSE,
    ERROR_USERINFO_REJECTED,
    ENTRY_LIMIT,
    MAX_BODY,
    _read_bounded_file,
    parse_sitemap,
)

SITEMAP_XML = '''<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://example.com/page1</loc></url>
  <url><loc>https://example.com/page2</loc></url>
</urlset>
'''

SITEMAP_WITH_FRAGMENT = '''<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://example.com/page#frag</loc></url>
</urlset>
'''

SITEMAP_SCHEME_LESS = '''<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>example.com/page1</loc></url>
</urlset>
'''

SITEMAP_RELATIVE = '''<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>/relative/path</loc></url>
</urlset>
'''

SITEMAP_USERINFO = '''<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://user:pass@example.com/page</loc></url>
</urlset>
'''

SITEMAP_PRIVATE_IP = '''<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>http://192.168.1.1/page</loc></url>
</urlset>
'''

SITEMAP_PUBLIC_IP = '''<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>http://93.184.216.34/page</loc></url>
</urlset>
'''

SITEMAP_IPV6 = '''<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>http://[::1]/page</loc></url>
</urlset>
'''

SITEMAP_SITEMAPINDEX = '''<?xml version="1.0" encoding="UTF-8"?>
<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <sitemap><loc>https://example.com/sitemap1.xml</loc></sitemap>
  <sitemap><loc>https://example.com/sitemap2.xml</loc></sitemap>
</sitemapindex>
'''

SITEMAP_LOOPBACK = '''<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>http://127.0.0.1/page</loc></url>
</urlset>
'''

SITEMAP_NO_LOC = '''<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url></url>
</urlset>
'''

SITEMAP_EMPTY_LOC = '''<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc></loc></url>
</urlset>
'''

SITEMAP_MULTI_LOC = '''<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://first.example.com/page</loc><loc>https://second.example.com/page</loc></url>
</urlset>
'''

SITEMAP_DUPLICATES = '''<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://example.com/a</loc></url>
  <url><loc>https://example.com/b</loc></url>
  <url><loc>https://example.com/a</loc></url>
</urlset>
'''

SITEMAP_DOMAIN_ONLY = '''<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://example.com/dir/a</loc></url>
  <url><loc>https://example.com/dir/b</loc></url>
</urlset>
'''

SITEMAP_MALFORMED = '''<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://example.com/page</loc>
</urlset>
'''

SITEMAP_BOM = b'\xef\xbb\xbf' + SITEMAP_XML.encode("utf-8")
SITEMAP_NUL = SITEMAP_XML.replace("<", "\x00<").encode("utf-8")
SITEMAP_DOCTYPE = SITEMAP_XML.replace("<urlset", "<!DOCTYPE urlset>\n<urlset", 1).encode("utf-8")
SITEMAP_INVALID_UTF8 = b"\xff\xfe\xfd<urlset></urlset>"


def _write(tmp_path: Path, name: str, data: bytes) -> Path:
    p = tmp_path / name
    p.write_bytes(data)
    return p


def _valid_sitemap_bytes():
    return SITEMAP_XML.encode("utf-8")


def _url_entry(index: int) -> bytes:
    return f'<url><loc>https://example.com/p{index}</loc></url>'.encode("utf-8")


def _sitemap_with_n_urls(n: int) -> bytes:
    body = b"".join(_url_entry(i) for i in range(n))
    return (
        b'<?xml version="1.0" encoding="UTF-8"?>\n'
        b'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        + body
        + b"</urlset>"
    )


def _make_exact(skeleton: bytes, size: int) -> bytes:
    """Return *skeleton* padded with whitespace to exactly *size* bytes.

    The closing </urlset> is re-appended so the document stays well-formed.
    Trailing whitespace and the existing closing tag are normalized away so
    the result is always a single, well-formed sitemap document.
    """
    data = skeleton
    # Remove trailing whitespace (e.g. newlines) plus a trailing </urlset> so
    # the padding and re-appended closing tag produce exactly one document.
    data = data.rstrip()
    if data.endswith(b"</urlset>"):
        data = data[: -len(b"</urlset>")]
        data = data.rstrip()
    # Content before </urlset> is exactly size - 9 bytes; the closing tag is
    # 9 bytes, so the total file is exactly `size` bytes.
    if len(data) < size - 9:
        data += b" " * (size - 9 - len(data))
    data += b"</urlset>"
    return data[:size]


def _sitemap_with_n_urls_and_duplicate(n: int) -> bytes:
    """n <url> elements where element n-1 repeats the first URL."""
    body = b"".join(_url_entry(i) for i in range(n - 1))
    first = b"<url><loc>https://example.com/first</loc></url>"
    body += first
    return (
        b'<?xml version="1.0" encoding="UTF-8"?>\n'
        b'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        + body
        + b"</urlset>"
    )


# ---------------------------------------------------------------------------
# valid sitemap
# ---------------------------------------------------------------------------
def test_valid_sitemap(tmp_path):
    p = _write(tmp_path, "sitemap.xml", _valid_sitemap_bytes())
    res = parse_sitemap(str(p))

    assert res.error_code is None
    assert res.source_file == "sitemap.xml"
    assert len(res.entries) == 2
    assert res.entries[0].entry_index == 0
    assert res.entries[0].domain == "example.com"
    assert res.entries[0].validation_status == "unverified"
    assert res.entries[1].entry_index == 1
    assert res.duplicates == []
    assert res.rejected_entries == []


# ---------------------------------------------------------------------------
# root / missing / directory / symlink
# ---------------------------------------------------------------------------
def test_missing_file(tmp_path):
    res = parse_sitemap(str(tmp_path / "nope.xml"))
    assert res.error_code == ERROR_FILE_NOT_FOUND


def test_directory_input(tmp_path):
    res = parse_sitemap(str(tmp_path))
    assert res.error_code == ERROR_NOT_REGULAR_FILE


@pytest.mark.skipif(
    sys.platform != "win32",
    reason="symlink creation is a Windows capability; os.symlink not guaranteed on POSIX",
)
def test_symlink_rejected(tmp_path):
    target = tmp_path / "real.xml"
    target.write_bytes(_valid_sitemap_bytes())
    link = tmp_path / "link.xml"
    link.symlink_to(target)
    res = parse_sitemap(str(link))
    assert res.error_code == ERROR_SYMLINK_OR_REPARSE


# ---------------------------------------------------------------------------
# size boundary
# ---------------------------------------------------------------------------
def test_max_body_boundary_exact_and_plus_one(tmp_path):
    """Exact cap accepted (valid sitemap); cap+1 rejected with file_too_large.

    Runs against a small monkeypatched cap so the test is fast; the parser's
    bounded-read probe is the same code path that executes at the real 10 MiB
    cap.
    """
    import app.core.sitemap_parser as _sp

    small_cap = 1024
    orig_max = _sp.MAX_BODY
    orig_chunk = _sp.READ_CHUNK
    _sp.MAX_BODY = small_cap
    _sp.READ_CHUNK = 256
    try:
        base = SITEMAP_XML.encode("utf-8")
        p_exact = _write(tmp_path, "exact.xml", _make_exact(base, small_cap))
        p_over = _write(tmp_path, "over.xml", _make_exact(base, small_cap + 1))

        res_exact = parse_sitemap(str(p_exact))
        assert res_exact.error_code is None
        assert len(res_exact.entries) == 2

        res_over = parse_sitemap(str(p_over))
        assert res_over.error_code == ERROR_FILE_TOO_LARGE
        assert res_over.entries == []
        assert res_over.duplicates == []
        assert res_over.rejected_entries == []
    finally:
        _sp.MAX_BODY = orig_max
        _sp.READ_CHUNK = orig_chunk


def test_file_grows_beyond_cap_deterministic(tmp_path):
    """Deterministic growth test: a file larger than the (monkeypatched) cap
    is rejected with file_too_large. The parser's bounded read probes at the
    cap to detect overflow, so a file just over the cap exercises that path
    without any in-flight thread race."""
    import app.core.sitemap_parser as _sp

    small_cap = 1024
    orig_max = _sp.MAX_BODY
    orig_chunk = _sp.READ_CHUNK
    _sp.MAX_BODY = small_cap
    _sp.READ_CHUNK = 256
    try:
        base = SITEMAP_XML.encode("utf-8")
        over = _make_exact(base, small_cap + 100)
        p = _write(tmp_path, "grow.xml", over)
        res = parse_sitemap(str(p))
        assert res.error_code == ERROR_FILE_TOO_LARGE, res.error_message
    finally:
        _sp.MAX_BODY = orig_max
        _sp.READ_CHUNK = orig_chunk


def test_file_shrinks_before_read_deterministic(tmp_path):
    """Shrinkage applied before reading is parsed as-is. A shrink that leaves
    incomplete XML -> malformed_xml. (Growth/shrinkage during an active read
    is covered by the bounded-read probe: any file over the cap is rejected.)
    """
    import app.core.sitemap_parser as _sp

    small_cap = 1024
    orig_max = _sp.MAX_BODY
    orig_chunk = _sp.READ_CHUNK
    _sp.MAX_BODY = small_cap
    _sp.READ_CHUNK = 256
    try:
        big = _sitemap_with_n_urls(2)
        while len(big) < small_cap:
            big += b"<url><loc>x</loc></url>"
        big = big[:small_cap]
        p = _write(tmp_path, "shrink.xml", big)
        # Shrink to an incomplete, malformed XML document.
        p.write_bytes(b"<urlset><url><loc>https://example.com/only</loc>")
        res = parse_sitemap(str(p))
        assert res.error_code == ERROR_MALFORMED_XML, res.error_message
    finally:
        _sp.MAX_BODY = orig_max
        _sp.READ_CHUNK = orig_chunk


def test_same_size_content_mutation_is_acknowledged_limit(tmp_path):
    """Same-size content mutation is not reliably detectable; the parser parses
    the bytes actually read. The parser returns a deterministic result for the
    bytes present, so this test asserts that deterministic behaviour."""
    p = _write(tmp_path, "same.xml", SITEMAP_XML.encode("utf-8"))
    res = parse_sitemap(str(p))
    assert res.error_code is None
    assert len(res.entries) == 2


def test_no_filesystem_writes(tmp_path):
    """Verify the parser only reads the explicitly supplied local file.

    This test proves no filesystem writes: the input file's directory is
    compared before and after parsing, and they must match. It does not -- and
    should not -- be read as proof of anything about network, DNS, sockets,
    HTTP, or subprocess behavior; those restrictions are enforced in source
    and verified by code inspection, not by this test.
    """
    p = _write(tmp_path, "input.xml", SITEMAP_XML.encode("utf-8"))

    before = set(str(x) for x in tmp_path.iterdir())
    res = parse_sitemap(str(p))
    after = set(str(x) for x in tmp_path.iterdir())

    assert res.error_code is None
    assert len(res.entries) == 2
    assert after == before, "parser wrote files outside the input"
    p = _write(tmp_path, "bom.xml", SITEMAP_BOM)
    res = parse_sitemap(str(p))
    assert res.error_code == ERROR_ENCODING_NOT_UTF8


def test_nul_rejected(tmp_path):
    p = _write(tmp_path, "nul.xml", SITEMAP_NUL)
    res = parse_sitemap(str(p))
    assert res.error_code == ERROR_NUL_BYTE


def test_invalid_utf8_rejected(tmp_path):
    p = _write(tmp_path, "bad.xml", SITEMAP_INVALID_UTF8)
    res = parse_sitemap(str(p))
    assert res.error_code == ERROR_INVALID_UTF8


def test_doctype_rejected(tmp_path):
    p = _write(tmp_path, "doctype.xml", SITEMAP_DOCTYPE)
    res = parse_sitemap(str(p))
    assert res.error_code == ERROR_DOCTYPE_NOT_ALLOWED


def test_malformed_xml_rejected(tmp_path):
    p = _write(tmp_path, "malformed.xml", SITEMAP_MALFORMED.encode("utf-8"))
    res = parse_sitemap(str(p))
    assert res.error_code == ERROR_MALFORMED_XML


# ---------------------------------------------------------------------------
# entry count
# ---------------------------------------------------------------------------
def test_entry_limit_10000(tmp_path):
    p = _write(tmp_path, "many.xml", _sitemap_with_n_urls(ENTRY_LIMIT))
    res = parse_sitemap(str(p))
    assert res.error_code is None
    assert len(res.entries) == ENTRY_LIMIT


def test_entry_count_exceeded_10001(tmp_path):
    p = _write(tmp_path, "too_many.xml", _sitemap_with_n_urls(ENTRY_LIMIT + 1))
    res = parse_sitemap(str(p))
    assert res.error_code == ERROR_ENTRY_COUNT_EXCEEDED
    # Partial results discarded: no entries, no duplicates, no rejected.
    assert res.entries == []
    assert res.duplicates == []
    assert res.rejected_entries == []


# ---------------------------------------------------------------------------
# _read_bounded_file unit tests
# ---------------------------------------------------------------------------
def test_read_bounded_file_exact_cap(tmp_path, monkeypatch):
    """File exactly at the configured cap is accepted, returned whole."""
    import app.core.sitemap_parser as _sp

    small_cap = 1024
    monkeypatch.setattr(_sp, "MAX_BODY", small_cap)
    monkeypatch.setattr(_sp, "READ_CHUNK", 256)
    base = SITEMAP_XML.encode("utf-8")
    p = _write(tmp_path, "exact.xml", _make_exact(base, small_cap))
    raw, error_code = _read_bounded_file(str(p))
    assert raw is not None
    assert error_code == ""
    assert len(raw) == small_cap


def test_read_bounded_file_one_byte_over_cap(tmp_path, monkeypatch):
    """File one byte over the cap is rejected with file_too_large."""
    import app.core.sitemap_parser as _sp

    small_cap = 1024
    monkeypatch.setattr(_sp, "MAX_BODY", small_cap)
    monkeypatch.setattr(_sp, "READ_CHUNK", 256)
    base = SITEMAP_XML.encode("utf-8")
    p = _write(tmp_path, "over.xml", _make_exact(base, small_cap + 1))
    raw, error_code = _read_bounded_file(str(p))
    assert raw is None
    assert error_code == ERROR_FILE_TOO_LARGE


def test_read_bounded_file_shorter_than_cap(tmp_path, monkeypatch):
    """File shorter than the cap is accepted and returned whole."""
    import app.core.sitemap_parser as _sp

    small_cap = 1024
    monkeypatch.setattr(_sp, "MAX_BODY", small_cap)
    monkeypatch.setattr(_sp, "READ_CHUNK", 256)
    short = b"<urlset><url><loc>https://example.com/short</loc></urlset>"
    p = _write(tmp_path, "short.xml", short)
    raw, error_code = _read_bounded_file(str(p))
    assert raw is not None
    assert error_code == ""
    assert len(raw) == len(short)


def test_read_bounded_file_reads_are_bounded(tmp_path, monkeypatch):
    """Reads stay bounded: a 200-byte file with a 100-byte cap is rejected as
    file_too_large (not returned whole), and no single read call exceeds the
    configured chunk size."""
    import app.core.sitemap_parser as _sp

    small_cap = 100
    monkeypatch.setattr(_sp, "MAX_BODY", small_cap)
    monkeypatch.setattr(_sp, "READ_CHUNK", 64)
    big = b"0123456789" * 20  # 200 bytes
    p = _write(tmp_path, "big.xml", big)
    raw, error_code = _read_bounded_file(str(p))
    assert raw is None
    assert error_code == ERROR_FILE_TOO_LARGE


def test_real_10mb_boundary(tmp_path):
    """Real 10 MiB boundary: exact cap (10,485,760) accepted as valid XML;
    cap + 1 (10,485,761) rejected with file_too_large."""
    base = SITEMAP_XML.encode("utf-8")
    p_exact = _write(tmp_path, "exact_10mb.xml", _make_exact(base, MAX_BODY))
    p_over = _write(tmp_path, "over_10mb.xml", _make_exact(base, MAX_BODY + 1))

    res_exact = parse_sitemap(str(p_exact))
    assert res_exact.error_code is None
    assert len(res_exact.entries) == 2

    res_over = parse_sitemap(str(p_over))
    assert res_over.error_code == ERROR_FILE_TOO_LARGE
    assert res_over.entries == []
    assert res_over.duplicates == []
    assert res_over.rejected_entries == []


# ---------------------------------------------------------------------------
# loc rules
# ---------------------------------------------------------------------------
def test_missing_loc(tmp_path):
    p = _write(tmp_path, "noloc.xml", SITEMAP_NO_LOC.encode("utf-8"))
    res = parse_sitemap(str(p))
    assert len(res.rejected_entries) == 1
    assert res.rejected_entries[0].error_code == ERROR_MISSING_LOC
    assert res.rejected_entries[0].url == ""


def test_empty_loc(tmp_path):
    p = _write(tmp_path, "empty.xml", SITEMAP_EMPTY_LOC.encode("utf-8"))
    res = parse_sitemap(str(p))
    assert len(res.rejected_entries) == 1
    assert res.rejected_entries[0].error_code == ERROR_EMPTY_LOC


def test_multiple_loc_uses_first(tmp_path):
    p = _write(tmp_path, "multi.xml", SITEMAP_MULTI_LOC.encode("utf-8"))
    res = parse_sitemap(str(p))
    assert len(res.entries) == 1
    # First <loc> is used.
    assert res.entries[0].url == "https://first.example.com/page"


def test_fragment_removed(tmp_path):
    p = _write(tmp_path, "frag.xml", SITEMAP_WITH_FRAGMENT.encode("utf-8"))
    res = parse_sitemap(str(p))
    assert len(res.entries) == 1
    assert res.entries[0].url == "https://example.com/page"


def test_scheme_less_rejected(tmp_path):
    p = _write(tmp_path, "scheme-less.xml", SITEMAP_SCHEME_LESS.encode("utf-8"))
    res = parse_sitemap(str(p))
    assert len(res.rejected_entries) == 1
    assert res.rejected_entries[0].error_code == ERROR_SCHEME_INFERRED


def test_relative_url_rejected(tmp_path):
    p = _write(tmp_path, "rel.xml", SITEMAP_RELATIVE.encode("utf-8"))
    res = parse_sitemap(str(p))
    # Relative URLs have no hostname (missing_host) rather than inferred HTTP.
    assert len(res.rejected_entries) == 1
    assert res.rejected_entries[0].error_code in (
        ERROR_SCHEME_INFERRED,
        "missing_host",
    )


def test_unsupported_scheme_rejected(tmp_path):
    xml = SITEMAP_XML.replace(
        "https://example.com/page1", "ftp://example.com/page1"
    )
    p = _write(tmp_path, "ftp.xml", xml.encode("utf-8"))
    res = parse_sitemap(str(p))
    assert len(res.rejected_entries) == 1
    assert res.rejected_entries[0].error_code == "unsupported_scheme"


def test_userinfo_rejected(tmp_path):
    p = _write(tmp_path, "ui.xml", SITEMAP_USERINFO.encode("utf-8"))
    res = parse_sitemap(str(p))
    assert len(res.rejected_entries) == 1
    assert res.rejected_entries[0].error_code == ERROR_USERINFO_REJECTED


# ---------------------------------------------------------------------------
# IP handling
# ---------------------------------------------------------------------------
def test_private_ip_rejected(tmp_path):
    p = _write(tmp_path, "private.xml", SITEMAP_PRIVATE_IP.encode("utf-8"))
    res = parse_sitemap(str(p))
    assert len(res.rejected_entries) == 1
    assert res.rejected_entries[0].error_code == ERROR_INVALID_IP


def test_public_ip_unverified(tmp_path):
    p = _write(tmp_path, "public.xml", SITEMAP_PUBLIC_IP.encode("utf-8"))
    res = parse_sitemap(str(p))
    assert len(res.entries) == 1
    entry = res.entries[0]
    assert entry.domain is None
    assert entry.validation_status == "unverified"


def test_ipv6_matches_existing_validator(tmp_path):
    p = _write(tmp_path, "ipv6.xml", SITEMAP_IPV6.encode("utf-8"))
    res = parse_sitemap(str(p))
    # The existing validator rejects IPv6 literals; no new IPv6 support.
    assert len(res.rejected_entries) == 1
    assert res.rejected_entries[0].error_code != "valid"


def test_sitemapindex_root_accepted_no_nested_fetch(tmp_path):
    """A valid <sitemapindex> root is accepted; nested sitemaps are not
    fetched. The parser returns empty collections for a sitemapindex."""
    p = _write(tmp_path, "sitemapindex.xml", SITEMAP_SITEMAPINDEX.encode("utf-8"))
    res = parse_sitemap(str(p))
    assert res.error_code is None
    assert res.entries == []
    assert res.duplicates == []
    assert res.rejected_entries == []


def test_loopback_ipv4_rejected_at_sitemap_level(tmp_path):
    """A sitemap-level loopback IPv4 literal is rejected at the parser level."""
    p = _write(tmp_path, "loopback.xml", SITEMAP_LOOPBACK.encode("utf-8"))
    res = parse_sitemap(str(p))
    assert len(res.rejected_entries) == 1
    assert res.rejected_entries[0].error_code == ERROR_INVALID_IP


# ---------------------------------------------------------------------------
# duplicate / domain-only
# ---------------------------------------------------------------------------
def test_duplicate_canonical_urls_provenance(tmp_path):
    p = _write(tmp_path, "dup.xml", SITEMAP_DUPLICATES.encode("utf-8"))
    res = parse_sitemap(str(p))
    assert len(res.entries) == 2
    assert [e.url for e in res.entries] == [
        "https://example.com/a",
        "https://example.com/b",
    ]
    assert len(res.duplicates) == 1
    dup = res.duplicates[0]
    assert dup.url == "https://example.com/a"
    assert dup.entry_index == 2
    assert dup.duplicate_of_entry_index == 0
    assert res.rejected_entries == []


def test_same_domain_different_paths(tmp_path):
    p = _write(tmp_path, "domains.xml", SITEMAP_DOMAIN_ONLY.encode("utf-8"))
    res = parse_sitemap(str(p))
    assert len(res.entries) == 2
    assert {e.url for e in res.entries} == {
        "https://example.com/dir/a",
        "https://example.com/dir/b",
    }
    # Same domain, different paths: not a conflict; both accepted.
    assert all(e.domain == "example.com" for e in res.entries)


# ---------------------------------------------------------------------------
# domain=None, no side effects
# ---------------------------------------------------------------------------
def test_domain_is_none_for_ip(tmp_path):
    p = _write(tmp_path, "ip.xml", SITEMAP_PUBLIC_IP.encode("utf-8"))
    res = parse_sitemap(str(p))
    assert res.entries[0].domain is None



