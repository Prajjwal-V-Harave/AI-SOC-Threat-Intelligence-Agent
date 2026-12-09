"""Decide a dataset's log type: explicit choice > `log_type` column > header heuristics."""
from typing import Any

from app.core.enums import LogType
from app.core.exceptions import BadRequestError
from app.ingestion.normalizer import ALIASES, is_null

_NETWORK_MARKERS = set(ALIASES["bytes_sent"]) | set(ALIASES["bytes_received"])
_FIREWALL_MARKERS = {"action", "fw_action", "rule", "rule_id", "rule_name", "policy", "firewall"}
_SYSTEM_MARKERS = set(ALIASES["event_id"]) | {
    "process", "process_name", "command", "level", "severity", "provider", "service",
}
_AUTH_OUTCOME_MARKERS = {"outcome", "status", "result"}


def detect_from_columns(columns: set[str]) -> LogType | None:
    has_dst = bool(columns & (set(ALIASES["dst_ip"]) | set(ALIASES["dst_port"])))
    if columns & _NETWORK_MARKERS:
        return LogType.NETWORK
    if columns & _FIREWALL_MARKERS and has_dst:
        return LogType.FIREWALL
    if columns & _SYSTEM_MARKERS:
        return LogType.SYSTEM
    if columns & set(ALIASES["username"]) and columns & _AUTH_OUTCOME_MARKERS:
        return LogType.AUTH
    if columns & (set(ALIASES["host"]) | set(ALIASES["message"]) | set(ALIASES["event_type"])):
        return LogType.SYSTEM
    return None


def _parse_type(value: str) -> LogType:
    try:
        return LogType(value.strip().lower())
    except ValueError:
        raise BadRequestError(
            f"Unknown log_type {value[:30]!r}. Use one of: auth, firewall, network, system."
        ) from None


def resolve_log_type(hint: str, records: list[dict[str, Any]]) -> LogType:
    """`hint` is the explicit request value: 'auto' or a LogType value."""
    if hint and hint != "auto":
        return _parse_type(hint)

    declared = {str(r["log_type"]).strip().lower() for r in records if not is_null(r.get("log_type"))}
    if len(declared) > 1:
        raise BadRequestError("File mixes several log types; upload each type as a separate file.")
    if declared:
        return _parse_type(declared.pop())

    columns: set[str] = set()
    for r in records[:200]:
        columns.update(r.keys())
    detected = detect_from_columns(columns)
    if detected is None:
        raise BadRequestError(
            "Could not determine the log type from the columns. "
            "Choose it explicitly (auth, firewall, network or system)."
        )
    return detected
