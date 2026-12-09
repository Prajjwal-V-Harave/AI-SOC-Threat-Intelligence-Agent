from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from app.detection.base import find_bursts, is_external_ip, is_internal_ip

T0 = datetime(2026, 3, 10, tzinfo=timezone.utc)


def ev(i, sec, port=None, size=0):
    return SimpleNamespace(id=i, timestamp=T0 + timedelta(seconds=sec), dst_port=port, bytes_sent=size)


def test_internal_external_ips():
    assert is_internal_ip("10.1.2.3") and is_internal_ip("192.168.0.1") and is_internal_ip("172.20.0.1")
    assert not is_internal_ip("8.8.8.8")
    # RFC 5737 documentation addresses are treated as EXTERNAL (demo attackers)
    assert is_external_ip("203.0.113.50") and is_external_ip("192.0.2.44")
    assert not is_external_ip(None) and not is_external_ip("not-an-ip")


def test_count_burst_threshold_boundary():
    nine = [ev(i, i * 10) for i in range(9)]
    ten = [ev(i, i * 10) for i in range(10)]
    assert find_bursts(nine, 300, 10) == []
    assert len(find_bursts(ten, 300, 10)) == 1


def test_burst_window_respected():
    spread = [ev(i, i * 100) for i in range(10)]  # 10 events over 900s, window 300s -> never 10 in a window
    assert find_bursts(spread, 300, 10) == []


def test_sustained_attack_is_one_burst():
    events = [ev(i, i * 7) for i in range(40)]
    bursts = find_bursts(events, 60, 8)  # 7s apart => 9 events fit in a 60s window
    assert len(bursts) == 1 and len(bursts[0]) == 40


def test_two_separate_attacks_are_two_bursts():
    a = [ev(i, i) for i in range(10)]
    b = [ev(100 + i, 10_000 + i) for i in range(10)]
    assert len(find_bursts(a + b, 60, 10)) == 2


def test_distinct_metric():
    same_port = [ev(i, i, port=22) for i in range(30)]
    many_ports = [ev(i, i, port=1000 + i) for i in range(15)]
    assert find_bursts(same_port, 60, 15, metric="distinct", key=lambda e: e.dst_port) == []
    assert len(find_bursts(many_ports, 60, 15, metric="distinct", key=lambda e: e.dst_port)) == 1


def test_sum_metric():
    flows = [ev(1, 0, size=300), ev(2, 10, size=300), ev(3, 20, size=300)]
    assert len(find_bursts(flows, 60, 900, metric="sum", weight=lambda e: e.bytes_sent)) == 1
    assert find_bursts(flows, 60, 901, metric="sum", weight=lambda e: e.bytes_sent) == []
