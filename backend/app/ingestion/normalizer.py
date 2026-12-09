"""Normalise heterogeneous log records into the unified LogEvent shape.

Rules (kept deliberately strict and explainable):
* Column names are matched case-insensitively through an alias table.
* Timestamps become timezone-aware UTC. Naive timestamps are ASSUMED to be UTC.
* A field that is present but invalid (bad IP, port out of range, ...) rejects the row
  with a reason; missing optional fields simply become None.
* All text is untrusted: control characters are stripped and lengths are capped.
"""
import ipaddress
import json
import math
import re
from datetime import datetime, timezone
from typing import Any

from app.core.enums import LogType, Outcome

MAX_USERNAME, MAX_HOST, MAX_EVENT_TYPE, MAX_MESSAGE, MAX_PROTOCOL = 128, 128, 64, 2000, 20
MAX_RAW_KEYS, MAX_RAW_VALUE = 60, 500
MIN_YEAR, MAX_YEAR = 2000, 2100

NULL_TOKENS = {"", "-", "n/a", "na", "null", "none", "nan"}

# canonical field -> accepted (normalised) source column names, in priority order
ALIASES: dict[str, list[str]] = {
    "timestamp": ["timestamp", "time", "datetime", "date_time", "event_time", "ts", "_time", "date"],
    "src_ip": ["src_ip", "source_ip", "srcip", "sourceip", "src", "source", "client_ip", "remote_ip",
               "ip", "ip_address", "source_address", "src_addr"],
    "dst_ip": ["dst_ip", "dest_ip", "destination_ip", "dstip", "destip", "destinationip", "dst",
               "dest", "destination", "server_ip", "dest_address", "dst_addr"],
    "src_port": ["src_port", "source_port", "srcport", "sport"],
    "dst_port": ["dst_port", "dest_port", "destination_port", "dstport", "dport", "port"],
    "protocol": ["protocol", "proto"],
    "username": ["username", "user", "user_name", "account", "account_name", "target_user", "uid"],
    "host": ["host", "hostname", "computer", "computer_name", "device", "workstation"],
    "event_type": ["event_type", "event", "event_name", "eventtype", "category", "activity"],
    "event_id": ["event_id", "eventid", "event_code", "eid"],
    "outcome": ["outcome", "status", "result", "action", "fw_action"],
    "bytes_sent": ["bytes_sent", "bytes_out", "sent_bytes", "out_bytes", "bytes_tx"],
    "bytes_received": ["bytes_received", "bytes_in", "received_bytes", "in_bytes", "bytes_rx"],
    "message": ["message", "msg", "description", "details", "text", "raw_message", "command"],
}

_SUCCESS = {"success", "successful", "succeeded", "ok", "accepted", "logon_success",
            "audit_success", "authenticated"}
_FAILURE = {"failure", "failed", "fail", "error", "invalid", "unsuccessful", "audit_failure",
            "bad_password", "invalid_password", "failed_password", "authentication_failure",
            "logon_failure"}
_ALLOW = {"allow", "allowed", "accept", "permit", "permitted", "pass"}
_DENY = {"deny", "denied", "drop", "dropped", "block", "blocked", "reject", "rejected",
         "refused", "discard"}

_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_NUMERIC = re.compile(r"^-?\d+(\.\d+)?$")
_TS_FORMATS = ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%Y-%m-%d %H:%M:%S,%f",
               "%Y-%m-%d %H:%M:%S.%f", "%d-%b-%Y %H:%M:%S", "%d/%b/%Y:%H:%M:%S %z")


class RecordError(ValueError):
    """A single record cannot be normalised. The message is safe to show to the user."""


def _short(v: Any) -> str:
    return repr(str(v)[:40])


def is_null(v: Any) -> bool:
    if v is None:
        return True
    if isinstance(v, float) and math.isnan(v):
        return True
    return isinstance(v, str) and v.strip().lower() in NULL_TOKENS


def pick(record: dict[str, Any], aliases: list[str]) -> Any | None:
    for a in aliases:
        if a in record and not is_null(record[a]):
            return record[a]
    return None


def parse_timestamp(value: Any) -> datetime:
    if isinstance(value, bool):
        raise RecordError("invalid timestamp")
    dt: datetime | None = None
    try:
        if isinstance(value, (int, float)) or (isinstance(value, str) and _NUMERIC.match(value.strip())):
            num = float(value)
            if abs(num) < 1e11:
                secs = num
            elif abs(num) < 1e14:
                secs = num / 1e3
            elif abs(num) < 1e17:
                secs = num / 1e6
            else:
                raise RecordError(f"unparseable timestamp {_short(value)}")
            dt = datetime.fromtimestamp(secs, tz=timezone.utc)
        elif isinstance(value, str):
            s = value.strip()
            try:
                dt = datetime.fromisoformat(s)
            except ValueError:
                for fmt in _TS_FORMATS:
                    try:
                        dt = datetime.strptime(s, fmt)
                        break
                    except ValueError:
                        continue
        else:
            raise RecordError("invalid timestamp")
    except (OverflowError, OSError, ValueError) as exc:
        if isinstance(exc, RecordError):
            raise
        raise RecordError(f"unparseable timestamp {_short(value)}") from None
    if dt is None:
        raise RecordError(f"unparseable timestamp {_short(value)}")
    dt = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    if not MIN_YEAR <= dt.year <= MAX_YEAR:
        raise RecordError(f"timestamp out of supported range {_short(value)}")
    return dt


def parse_ip(value: Any, field: str) -> str | None:
    if is_null(value):
        return None
    if not isinstance(value, str) or len(value.strip()) > 45:
        raise RecordError(f"invalid {field}")
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        raise RecordError(f"invalid {field}: {_short(value)}") from None


def to_int(value: Any, field: str) -> int:
    if isinstance(value, bool):
        raise RecordError(f"invalid {field}")
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if math.isfinite(value) and value.is_integer():
            return int(value)
        raise RecordError(f"invalid {field}")
    if isinstance(value, str):
        s = value.strip().replace(",", "")
        try:
            return int(s)
        except ValueError:
            try:
                f = float(s)
            except ValueError:
                raise RecordError(f"invalid {field}: {_short(value)}") from None
            if math.isfinite(f) and f.is_integer():
                return int(f)
    raise RecordError(f"invalid {field}")


def parse_port(value: Any, field: str) -> int | None:
    if is_null(value):
        return None
    n = to_int(value, field)
    if not 0 <= n <= 65535:
        raise RecordError(f"{field} out of range: {n}")
    return n


def parse_bytes(value: Any, field: str) -> int | None:
    if is_null(value):
        return None
    n = to_int(value, field)
    if not 0 <= n <= 2**63 - 1:
        raise RecordError(f"{field} out of range")
    return n


def clean_text(value: Any, max_len: int) -> str | None:
    if is_null(value):
        return None
    s = _CTRL.sub("", str(value)).strip()
    return s[:max_len] or None


def map_outcome(value: Any) -> Outcome:
    if is_null(value):
        return Outcome.OTHER
    key = re.sub(r"[\s\-]+", "_", str(value).strip().lower())
    if key in _SUCCESS:
        return Outcome.SUCCESS
    if key in _FAILURE:
        return Outcome.FAILURE
    if key in _ALLOW:
        return Outcome.ALLOW
    if key in _DENY:
        return Outcome.DENY
    return Outcome.OTHER


def sanitize_raw(record: dict[str, Any]) -> dict[str, Any]:
    """Keep the original record for evidence display; bounded and JSON-safe."""
    out: dict[str, Any] = {}
    for key, v in list(record.items())[:MAX_RAW_KEYS]:
        k = str(key)[:64]
        if v is None or isinstance(v, (bool, int)):
            out[k] = v
        elif isinstance(v, float):
            out[k] = v if math.isfinite(v) else None
        else:
            out[k] = _CTRL.sub("", v if isinstance(v, str) else json.dumps(v, default=str))[:MAX_RAW_VALUE]
    return out


def normalise_record(record: dict[str, Any], log_type: LogType) -> dict[str, Any]:
    """Return LogEvent column values (minus dataset_id/row_number) or raise RecordError."""
    ts_raw = pick(record, ALIASES["timestamp"])
    if ts_raw is None:
        raise RecordError("missing timestamp")
    out: dict[str, Any] = {
        "timestamp": parse_timestamp(ts_raw),
        "log_type": log_type,
        "src_ip": parse_ip(pick(record, ALIASES["src_ip"]), "src_ip"),
        "dst_ip": parse_ip(pick(record, ALIASES["dst_ip"]), "dst_ip"),
        "src_port": parse_port(pick(record, ALIASES["src_port"]), "src_port"),
        "dst_port": parse_port(pick(record, ALIASES["dst_port"]), "dst_port"),
        "protocol": (clean_text(pick(record, ALIASES["protocol"]), MAX_PROTOCOL) or "").upper() or None,
        "username": clean_text(pick(record, ALIASES["username"]), MAX_USERNAME),
        "host": clean_text(pick(record, ALIASES["host"]), MAX_HOST),
        "event_type": clean_text(
            pick(record, ALIASES["event_type"]) or pick(record, ALIASES["event_id"]), MAX_EVENT_TYPE
        ),
        "outcome": map_outcome(pick(record, ALIASES["outcome"])),
        "bytes_sent": parse_bytes(pick(record, ALIASES["bytes_sent"]), "bytes_sent"),
        "bytes_received": parse_bytes(pick(record, ALIASES["bytes_received"]), "bytes_received"),
        "message": clean_text(pick(record, ALIASES["message"]), MAX_MESSAGE),
        "raw": sanitize_raw(record),
    }
    _require_minimum_fields(out, log_type)
    return out


def _require_minimum_fields(out: dict[str, Any], log_type: LogType) -> None:
    ok = {
        LogType.AUTH: bool(out["username"] or out["src_ip"]),
        LogType.FIREWALL: bool(out["src_ip"]),
        LogType.NETWORK: bool(out["src_ip"]),
        LogType.SYSTEM: bool(out["host"] or out["message"] or out["event_type"]),
    }[log_type]
    if not ok:
        raise RecordError(f"missing required fields for a {log_type.value} log")
