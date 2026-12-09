import pytest

from app.core.enums import LogType
from app.core.exceptions import BadRequestError
from app.ingestion.log_type_detector import detect_from_columns, resolve_log_type


@pytest.mark.parametrize("cols,expected", [
    ({"timestamp", "src_ip", "username", "outcome", "event_type"}, LogType.AUTH),
    ({"time", "user", "status", "source_ip"}, LogType.AUTH),
    ({"timestamp", "src_ip", "dst_ip", "dst_port", "action", "rule"}, LogType.FIREWALL),
    ({"timestamp", "src_ip", "dst_ip", "bytes_sent", "bytes_received"}, LogType.NETWORK),
    ({"timestamp", "src_ip", "dst_ip", "action", "bytes_out"}, LogType.NETWORK),   # bytes wins
    ({"timestamp", "host", "event_id", "username", "message"}, LogType.SYSTEM),    # event_id wins over username
    ({"timestamp", "host", "message"}, LogType.SYSTEM),
    ({"timestamp", "foo", "bar"}, None),
])
def test_detect_from_columns(cols, expected):
    assert detect_from_columns(cols) == expected


def test_explicit_hint_wins():
    recs = [{"timestamp": "x", "bytes_sent": 1, "log_type": "auth"}]
    assert resolve_log_type("firewall", recs) is LogType.FIREWALL


def test_log_type_column_used_when_auto():
    recs = [{"timestamp": "x", "log_type": "Auth"}, {"timestamp": "y", "log_type": "auth"}]
    assert resolve_log_type("auto", recs) is LogType.AUTH


def test_mixed_log_type_column_rejected():
    with pytest.raises(BadRequestError, match="mixes"):
        resolve_log_type("auto", [{"log_type": "auth"}, {"log_type": "system"}])


def test_unknown_explicit_type_rejected():
    with pytest.raises(BadRequestError):
        resolve_log_type("dns", [{"timestamp": "x"}])
    with pytest.raises(BadRequestError):
        resolve_log_type("auto", [{"log_type": "dns"}])


def test_undetectable_requires_explicit_choice():
    with pytest.raises(BadRequestError, match="explicitly"):
        resolve_log_type("auto", [{"timestamp": "x", "foo": 1}])
