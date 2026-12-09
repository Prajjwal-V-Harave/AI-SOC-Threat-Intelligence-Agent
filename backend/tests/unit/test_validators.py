import pytest

from app.core.exceptions import BadRequestError, PayloadTooLargeError, UnsupportedFileError
from app.ingestion.validators import sanitize_filename, sanitize_name, validate_upload

OK = b"a,b\n1,2\n"
MAX = 1024


@pytest.mark.parametrize("raw,expected", [
    ("../../etc/passwd.csv", "passwd.csv"),
    ("C:\\Users\\bob\\logs.csv", "logs.csv"),
    ("/tmp/x/auth.json", "auth.json"),
    ("we<ir>d|name?.csv", "we_ir_d_name_.csv"),
    ("bad\x00name\n.csv", "badname.csv"),
    ("...", "upload"), (None, "upload"), ("", "upload"),
])
def test_sanitize_filename(raw, expected):
    assert sanitize_filename(raw) == expected


def test_sanitize_filename_length_capped():
    assert len(sanitize_filename("a" * 1000 + ".csv")) <= 255


def test_sanitize_name():
    assert sanitize_name("  My\x00 set ", "fb") == "My set"
    assert sanitize_name(None, "fb") == "fb"
    assert len(sanitize_name("n" * 999, "fb")) == 200


@pytest.mark.parametrize("fname,kind", [("a.csv", "csv"), ("A.CSV", "csv"), ("a.json", "json"),
                                        ("a.jsonl", "json"), ("a.ndjson", "json")])
def test_valid_extensions(fname, kind):
    assert validate_upload(fname, "text/plain", OK, MAX).kind == kind


@pytest.mark.parametrize("fname", ["a.exe", "a.txt", "a", "a.csv.exe", "a.xlsx", None, "a.csv.php"])
def test_invalid_extensions(fname):
    with pytest.raises(UnsupportedFileError):
        validate_upload(fname, None, OK, MAX)


def test_content_type_checks():
    assert validate_upload("a.csv", "text/csv; charset=utf-8", OK, MAX)
    assert validate_upload("a.csv", None, OK, MAX)
    for bad in ("image/png", "application/x-msdownload", "text/html"):
        with pytest.raises(UnsupportedFileError):
            validate_upload("a.csv", bad, OK, MAX)


def test_empty_and_whitespace_only():
    for data in (b"", b"   \n\n  "):
        with pytest.raises(BadRequestError):
            validate_upload("a.csv", None, data, MAX)


def test_size_limit():
    assert validate_upload("a.csv", None, b"x" * MAX, MAX)
    with pytest.raises(PayloadTooLargeError):
        validate_upload("a.csv", None, b"x" * (MAX + 1), MAX)


@pytest.mark.parametrize("data", [b"PK\x03\x04rest", b"%PDF-1.7", b"MZ\x90\x00", b"\x7fELF\x02",
                                  b"\x89PNG\r\n", b"\x1f\x8b\x08", b"a,b\n1,\x00\n"])
def test_binary_content_rejected_even_with_csv_extension(data):
    with pytest.raises(UnsupportedFileError):
        validate_upload("a.csv", None, data, MAX)


def test_non_utf8_rejected():
    with pytest.raises(UnsupportedFileError, match="UTF-8"):
        validate_upload("a.csv", None, "a,b\nz,\xe9\n".encode("latin-1"), MAX)


def test_utf8_bom_is_accepted_and_stripped():
    v = validate_upload("a.csv", None, b"\xef\xbb\xbfa,b\n1,2\n", MAX)
    assert v.text.startswith("a,b")
