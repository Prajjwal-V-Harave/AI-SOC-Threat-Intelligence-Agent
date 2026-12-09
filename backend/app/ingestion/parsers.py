"""Parse CSV / JSON / NDJSON text into raw records. No interpretation of values happens here."""
import csv
import io
import json
import re
from dataclasses import dataclass
from typing import Any

from app.core.exceptions import BadRequestError

MAX_COLUMNS = 100
MAX_FLATTEN_DEPTH = 3
_LIST_KEYS = ("events", "logs", "records", "data", "items")


@dataclass(frozen=True)
class RawRecord:
    row_number: int            # 1-based position of the record in the file (header excluded)
    data: dict[str, Any]


@dataclass(frozen=True)
class Rejection:
    row_number: int
    reason: str


def normalise_header(name: Any) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", str(name).strip().lower()).strip("_")
    return s


def _flatten(obj: dict, prefix: str = "", depth: int = 0) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in obj.items():
        key = normalise_header(k)
        if not key:
            continue
        full = f"{prefix}_{key}" if prefix else key
        if isinstance(v, dict) and depth < MAX_FLATTEN_DEPTH:
            for fk, fv in _flatten(v, full, depth + 1).items():
                out.setdefault(fk, fv)
        elif isinstance(v, (dict, list)):
            out.setdefault(full, json.dumps(v, default=str)[:500])
        else:
            out.setdefault(full, v)
    return out


def _check_rows(count: int, max_rows: int) -> None:
    if count > max_rows:
        raise BadRequestError(f"File has more than the allowed {max_rows} rows.")


# ---------------------------------------------------------------- CSV
def parse_csv(text: str, max_rows: int) -> tuple[list[RawRecord], list[Rejection]]:
    first_line = text.split("\n", 1)[0]
    delimiter = max(",;\t|", key=lambda d: (first_line.count(d), d == ","))
    reader = csv.reader(io.StringIO(text, newline=""), delimiter=delimiter)
    try:
        header = next(reader)
    except StopIteration:
        raise BadRequestError("The CSV file is empty.") from None
    except csv.Error:
        raise BadRequestError("Malformed CSV header.") from None

    cols: list[tuple[int, str]] = []
    seen: dict[str, int] = {}
    for idx, h in enumerate(header):
        n = normalise_header(h)
        if not n:
            continue
        seen[n] = seen.get(n, 0) + 1
        cols.append((idx, n if seen[n] == 1 else f"{n}_{seen[n]}"))
    if not cols:
        raise BadRequestError("The CSV file has no usable header row.")
    if len(cols) > MAX_COLUMNS:
        raise BadRequestError(f"The CSV file has more than {MAX_COLUMNS} columns.")

    records: list[RawRecord] = []
    rejections: list[Rejection] = []
    row_no = 0
    try:
        for row in reader:
            row_no += 1
            _check_rows(row_no, max_rows)
            if not any(cell.strip() for cell in row):
                continue  # blank line
            if len(row) > len(header):
                rejections.append(Rejection(row_no, "more fields than header columns"))
                continue
            records.append(RawRecord(row_no, {name: row[i] for i, name in cols if i < len(row)}))
    except csv.Error:
        raise BadRequestError(f"Malformed CSV near data row {row_no + 1}.") from None
    return records, rejections


# --------------------------------------------------------------- JSON
def _records_from_items(items: list[Any]) -> tuple[list[RawRecord], list[Rejection]]:
    records: list[RawRecord] = []
    rejections: list[Rejection] = []
    for i, item in enumerate(items, start=1):
        if isinstance(item, dict):
            records.append(RawRecord(i, _flatten(item)))
        else:
            rejections.append(Rejection(i, "record is not a JSON object"))
    return records, rejections


def parse_json(text: str, max_rows: int) -> tuple[list[RawRecord], list[Rejection]]:
    try:
        obj = json.loads(text)
    except RecursionError:
        raise BadRequestError("JSON is nested too deeply.") from None
    except json.JSONDecodeError:
        return _parse_ndjson(text, max_rows)

    if isinstance(obj, dict):
        for key in _LIST_KEYS:
            if isinstance(obj.get(key), list):
                obj = obj[key]
                break
        else:
            obj = [obj]  # a single record
    if not isinstance(obj, list):
        raise BadRequestError("JSON must be an array of objects (or an object containing one).")
    _check_rows(len(obj), max_rows)
    return _records_from_items(obj)


def _parse_ndjson(text: str, max_rows: int) -> tuple[list[RawRecord], list[Rejection]]:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    _check_rows(len(lines), max_rows)
    items: list[Any] = []
    bad: set[int] = set()
    for i, ln in enumerate(lines, start=1):
        try:
            items.append(json.loads(ln))
        except (json.JSONDecodeError, RecursionError):
            if i == 1:
                raise BadRequestError("Invalid JSON: file is neither valid JSON nor NDJSON.") from None
            items.append(None)
            bad.add(i)
    records, rejections = _records_from_items(items)
    rejections = [r for r in rejections if r.row_number not in bad]
    rejections += [Rejection(n, "invalid JSON on this line") for n in sorted(bad)]
    rejections.sort(key=lambda r: r.row_number)
    return records, rejections


def parse_text(text: str, kind: str, max_rows: int) -> tuple[list[RawRecord], list[Rejection]]:
    if kind == "csv":
        return parse_csv(text, max_rows)
    if kind == "json":
        return parse_json(text, max_rows)
    raise BadRequestError("Unsupported file kind.")
