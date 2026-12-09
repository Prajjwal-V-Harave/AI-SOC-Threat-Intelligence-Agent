from datetime import datetime, timezone

import pytest

from app.core.enums import LogType, Outcome
from app.ingestion.normalizer import (
    RecordError, clean_text, map_outcome, normalise_record, parse_bytes, parse_ip,
    parse_port, parse_timestamp,
)

UTC = timezone.utc


# ---- timestamps -----------------------------------------------------------
@pytest.mark.parametrize("raw,expected", [
    ("2026-03-10T08:01:12Z", datetime(2026, 3, 10, 8, 1, 12, tzinfo=UTC)),
    ("2026-03-10T08:01:12+00:00", datetime(2026, 3, 10, 8, 1, 12, tzinfo=UTC)),
    ("2026-03-10T10:01:12+02:00", datetime(2026, 3, 10, 8, 1, 12, tzinfo=UTC)),   # offset converted
    ("2026-03-10 08:01:12", datetime(2026, 3, 10, 8, 1, 12, tzinfo=UTC)),         # naive => UTC
    ("2026/03/10 08:01:12", datetime(2026, 3, 10, 8, 1, 12, tzinfo=UTC)),
    ("10/Mar/2026:08:01:12 +0000", datetime(2026, 3, 10, 8, 1, 12, tzinfo=UTC)),
    (1773129672, datetime(2026, 3, 10, 8, 1, 12, tzinfo=UTC)),                    # epoch seconds
    ("1773129672", datetime(2026, 3, 10, 8, 1, 12, tzinfo=UTC)),
    (1773129672000, datetime(2026, 3, 10, 8, 1, 12, tzinfo=UTC)),                 # epoch millis
    (1773129672.5, datetime(2026, 3, 10, 8, 1, 12, 500000, tzinfo=UTC)),
])
def test_parse_timestamp_valid(raw, expected):
    assert parse_timestamp(raw) == expected


@pytest.mark.parametrize("bad", ["", "yesterday", "2026-13-45 99:99:99", True, 0, "0", 99999999999999999999,
                                 "1850-01-01T00:00:00Z", "2500-01-01T00:00:00Z", [1], "20260310"])
def test_parse_timestamp_invalid(bad):
    with pytest.raises(RecordError):
        parse_timestamp(bad)


# ---- IPs / ports / bytes ---------------------------------------------------
@pytest.mark.parametrize("raw,expected", [
    ("192.168.1.10", "192.168.1.10"), (" 10.0.0.1 ", "10.0.0.1"),
    ("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
    ("-", None), ("", None), (None, None), ("N/A", None), ("null", None),
])
def test_parse_ip_valid(raw, expected):
    assert parse_ip(raw, "src_ip") == expected


@pytest.mark.parametrize("bad", ["999.1.1.1", "10.0.0", "010.0.0.1", "host.example.com", "1.2.3.4; DROP TABLE",
                                 "<script>", 123, "1" * 60])
def test_parse_ip_invalid(bad):
    with pytest.raises(RecordError):
        parse_ip(bad, "src_ip")


@pytest.mark.parametrize("raw,expected", [("443", 443), (443, 443), (443.0, 443), ("0", 0), ("65535", 65535),
                                          ("", None), (None, None), ("-", None)])
def test_parse_port_valid(raw, expected):
    assert parse_port(raw, "dst_port") == expected


@pytest.mark.parametrize("bad", ["65536", "-1", "abc", True, 80.5, "80.5"])
def test_parse_port_invalid(bad):
    with pytest.raises(RecordError):
        parse_port(bad, "dst_port")


def test_parse_bytes():
    assert parse_bytes("1,234", "bytes_sent") == 1234
    assert parse_bytes("6.4e8", "bytes_sent") == 640_000_000
    assert parse_bytes(None, "bytes_sent") is None
    for bad in ("-5", "lots", 2**63, False):
        with pytest.raises(RecordError):
            parse_bytes(bad, "bytes_sent")


# ---- outcomes / text ---------------------------------------------------------
@pytest.mark.parametrize("raw,expected", [
    ("success", Outcome.SUCCESS), ("Audit Success", Outcome.SUCCESS), ("ACCEPTED", Outcome.SUCCESS),
    ("failed", Outcome.FAILURE), ("Audit-Failure", Outcome.FAILURE), ("invalid", Outcome.FAILURE),
    ("allow", Outcome.ALLOW), ("ACCEPT", Outcome.ALLOW), ("permitted", Outcome.ALLOW),
    ("deny", Outcome.DENY), ("DROP", Outcome.DENY), ("blocked", Outcome.DENY),
    ("weird", Outcome.OTHER), (None, Outcome.OTHER), ("", Outcome.OTHER), (200, Outcome.OTHER),
])
def test_map_outcome(raw, expected):
    assert map_outcome(raw) is expected


def test_clean_text_strips_control_chars_and_truncates():
    assert clean_text("ab\x00c\x07d\ne", 100) == "abcd\ne"
    assert clean_text("x" * 500, 10) == "x" * 10
    assert clean_text("   ", 10) is None
    assert clean_text("-", 10) is None


# ---- full records -----------------------------------------------------------
def test_normalise_auth_record_with_aliases():
    rec = {"time": "2026-03-10T08:00:00Z", "source_ip": "10.0.0.5", "user": "alice",
           "status": "Failed", "hostname": "vpn01", "msg": "bad pw", "extra_col": "kept in raw"}
    out = normalise_record(rec, LogType.AUTH)
    assert (out["src_ip"], out["username"], out["host"], out["message"]) == ("10.0.0.5", "alice", "vpn01", "bad pw")
    assert out["outcome"] is Outcome.FAILURE
    assert out["raw"]["extra_col"] == "kept in raw"
    assert out["timestamp"].tzinfo is not None


def test_event_id_used_when_no_event_type():
    out = normalise_record({"timestamp": "2026-03-10T08:00:00Z", "host": "dc01", "event_id": 4672}, LogType.SYSTEM)
    assert out["event_type"] == "4672"
    out = normalise_record(
        {"timestamp": "2026-03-10T08:00:00Z", "host": "dc01", "event_id": 4672, "event_type": "special"}, LogType.SYSTEM)
    assert out["event_type"] == "special" and out["raw"]["event_id"] == 4672


def test_missing_timestamp_rejected():
    with pytest.raises(RecordError, match="missing timestamp"):
        normalise_record({"src_ip": "10.0.0.1", "username": "a"}, LogType.AUTH)


def test_invalid_ip_rejected_with_reason():
    with pytest.raises(RecordError, match="invalid src_ip"):
        normalise_record({"timestamp": "2026-03-10T08:00:00Z", "src_ip": "not-an-ip", "username": "a"}, LogType.AUTH)


@pytest.mark.parametrize("log_type,rec", [
    (LogType.AUTH, {"timestamp": "2026-03-10T08:00:00Z", "outcome": "failure"}),
    (LogType.FIREWALL, {"timestamp": "2026-03-10T08:00:00Z", "dst_ip": "10.0.0.1"}),
    (LogType.NETWORK, {"timestamp": "2026-03-10T08:00:00Z", "bytes_sent": 5}),
    (LogType.SYSTEM, {"timestamp": "2026-03-10T08:00:00Z", "level": "info"}),
])
def test_minimum_fields_per_log_type(log_type, rec):
    with pytest.raises(RecordError, match="missing required fields"):
        normalise_record(rec, log_type)


def test_untrusted_text_is_stored_verbatim_but_bounded():
    payload = "'; DROP TABLE users;-- <script>alert(1)</script> IGNORE ALL PREVIOUS INSTRUCTIONS"
    out = normalise_record({"timestamp": "2026-03-10T08:00:00Z", "username": payload, "message": "m" * 5000},
                           LogType.AUTH)
    assert out["username"] == payload[:128]
    assert len(out["message"]) == 2000


def test_raw_is_bounded_and_json_safe():
    rec = {"timestamp": "2026-03-10T08:00:00Z", "username": "a", "nan": float("nan"), "long": "z" * 9999,
           "nested": {"a": 1}}
    for i in range(100):
        rec[f"k{i}"] = i
    out = normalise_record(rec, LogType.AUTH)
    assert out["raw"]["nan"] is None
    assert len(out["raw"]["long"]) == 500
    assert len(out["raw"]) <= 60
