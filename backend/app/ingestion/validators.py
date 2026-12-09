"""Upload validation. Every check here runs BEFORE any parsing of the content."""
import re
from dataclasses import dataclass
from pathlib import PureWindowsPath

from app.core.exceptions import BadRequestError, PayloadTooLargeError, UnsupportedFileError

ALLOWED_EXTENSIONS = {".csv": "csv", ".json": "json", ".jsonl": "json", ".ndjson": "json"}
# Content-Type is client-supplied and advisory only; real validation is the content parse.
ALLOWED_CONTENT_TYPES = {
    "text/csv", "application/csv", "application/vnd.ms-excel", "text/plain",
    "application/json", "text/json", "application/x-json", "application/x-ndjson",
    "application/jsonl", "application/octet-stream",
}
BINARY_MAGIC = (b"PK\x03\x04", b"%PDF", b"MZ", b"\x7fELF", b"\x89PNG", b"\x1f\x8b", b"GIF8", b"\xff\xd8\xff")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")


@dataclass(frozen=True)
class ValidatedUpload:
    filename: str
    kind: str      # "csv" | "json"
    text: str


def sanitize_filename(raw: str | None) -> str:
    """Strip any path, control characters and unusual symbols. Used for display only."""
    name = _CTRL.sub("", raw or "")
    name = PureWindowsPath(name).name          # drops directories for both / and \ separators
    name = re.sub(r"[^A-Za-z0-9._ ()\-]", "_", name).strip(" .")
    return name[:255] or "upload"


def sanitize_name(name: str | None, fallback: str) -> str:
    cleaned = _CTRL.sub("", name or "").strip()
    return (cleaned or fallback)[:200]


def validate_upload(
    filename: str | None, content_type: str | None, data: bytes, max_bytes: int
) -> ValidatedUpload:
    safe_name = sanitize_filename(filename)
    ext = "." + safe_name.rsplit(".", 1)[-1].lower() if "." in safe_name else ""
    kind = ALLOWED_EXTENSIONS.get(ext)
    if kind is None:
        raise UnsupportedFileError("Only .csv and .json (or .jsonl/.ndjson) files are accepted.")

    if content_type:
        base = content_type.split(";")[0].strip().lower()
        if base not in ALLOWED_CONTENT_TYPES:
            raise UnsupportedFileError(f"Content type {base[:50]!r} is not allowed.")

    if len(data) == 0:
        raise BadRequestError("The uploaded file is empty.")
    if len(data) > max_bytes:
        raise PayloadTooLargeError(f"File exceeds the {max_bytes // (1024 * 1024)} MB limit.")

    if data.startswith(BINARY_MAGIC) or b"\x00" in data[:8192]:
        raise UnsupportedFileError("Binary files are not accepted; upload plain-text CSV or JSON.")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise UnsupportedFileError("File must be UTF-8 encoded text.") from None
    if "\x00" in text:
        raise UnsupportedFileError("File contains NUL characters.")
    if not text.strip():
        raise BadRequestError("The uploaded file is empty.")
    return ValidatedUpload(filename=safe_name, kind=kind, text=text)
