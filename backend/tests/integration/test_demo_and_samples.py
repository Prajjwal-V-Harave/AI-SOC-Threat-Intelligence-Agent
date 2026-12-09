import json

import pytest
from sqlalchemy import func, select

from app.config import SAMPLE_LOGS_DIR
from app.core.enums import LogType, Outcome
from app.models import Dataset, LogEvent

MANIFEST = json.loads((SAMPLE_LOGS_DIR / "manifest.json").read_text())


def test_demo_loads_all_datasets(client):
    r = client.post("/api/v1/logs/demo")
    assert r.status_code == 200
    body = r.json()
    assert body["created_count"] == 4 and body["existing_count"] == 0
    got = {d["dataset"]["source_filename"]: d for d in body["datasets"]}
    for entry in MANIFEST["datasets"]:
        d = got[entry["file"]]
        assert d["dataset"]["log_type"] == entry["log_type"]
        assert d["accepted_rows"] == entry["events"] and d["rejected_rows"] == 0
        assert d["dataset"]["is_demo"] is True


def test_demo_is_repeatable_without_duplicates(client, app):
    client.post("/api/v1/logs/demo")
    again = client.post("/api/v1/logs/demo").json()
    assert again["created_count"] == 0 and again["existing_count"] == 4
    assert len(client.get("/api/v1/logs/datasets").json()) == 4
    with app.state.session_factory() as s:
        total = s.scalar(select(func.count()).select_from(LogEvent))
    assert total == sum(e["events"] for e in MANIFEST["datasets"])


def test_demo_recreates_dataset_after_deletion(client):
    first = client.post("/api/v1/logs/demo").json()["datasets"][0]["dataset"]["id"]
    client.delete(f"/api/v1/logs/datasets/{first}")
    again = client.post("/api/v1/logs/demo").json()
    assert again["created_count"] == 1 and again["existing_count"] == 3


def test_demo_missing_files_is_safe_500(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    import app.config as cfg
    from app.main import create_app
    from tests.conftest import make_settings

    monkeypatch.setattr(cfg, "SAMPLE_LOGS_DIR", tmp_path)
    s = make_settings()
    monkeypatch.setattr(type(s), "sample_logs_dir", property(lambda self: tmp_path))
    with TestClient(create_app(s), raise_server_exceptions=False) as c:
        r = c.post("/api/v1/logs/demo")
    assert r.status_code == 500 and str(tmp_path) not in r.text


# --- the seeded scenarios really are in the data (oracle for Phase 3) ----------
@pytest.fixture
def loaded(client, app):
    client.post("/api/v1/logs/demo")
    with app.state.session_factory() as s:
        yield s


def _ds(s, name):
    return s.scalar(select(Dataset).where(Dataset.source_filename == name))


def _count(s, ds, **where):
    stmt = select(func.count()).select_from(LogEvent).where(LogEvent.dataset_id == ds.id)
    for k, v in where.items():
        stmt = stmt.where(getattr(LogEvent, k) == v)
    return s.scalar(stmt)


def test_auth_scenarios_present(loaded):
    ds = _ds(loaded, "auth.csv")
    assert ds.log_type is LogType.AUTH
    assert _count(loaded, ds, src_ip="203.0.113.50", outcome=Outcome.FAILURE) == 25
    assert _count(loaded, ds, src_ip="203.0.113.50", outcome=Outcome.SUCCESS) == 1
    assert _count(loaded, ds, src_ip="198.51.100.23", outcome=Outcome.FAILURE) == 8
    assert loaded.scalar(select(func.count(func.distinct(LogEvent.username))).where(
        LogEvent.dataset_id == ds.id, LogEvent.src_ip == "198.51.100.23")) == 8
    assert _count(loaded, ds, src_ip="10.0.1.12", username="bob", outcome=Outcome.FAILURE) == 6
    assert _count(loaded, ds, src_ip="192.0.2.44", outcome=Outcome.FAILURE) == 9
    assert _count(loaded, ds, src_ip="192.0.2.99", outcome=Outcome.SUCCESS) == 1


def test_firewall_scenarios_present(loaded):
    ds = _ds(loaded, "firewall.csv")
    assert ds.log_type is LogType.FIREWALL
    def distinct(col, ip):
        return loaded.scalar(select(func.count(func.distinct(col))).where(
            LogEvent.dataset_id == ds.id, LogEvent.src_ip == ip))
    assert distinct(LogEvent.dst_port, "203.0.113.77") == 40
    assert distinct(LogEvent.dst_ip, "203.0.113.88") == 12
    assert _count(loaded, ds, src_ip="198.51.100.200", outcome=Outcome.DENY) == 30
    assert _count(loaded, ds, src_ip="198.51.100.200", outcome=Outcome.ALLOW) == 0
    assert _count(loaded, ds, src_ip="10.0.1.5") == 120 and distinct(LogEvent.dst_port, "10.0.1.5") == 1
    assert distinct(LogEvent.dst_port, "10.0.1.6") == 14


def test_network_and_system_scenarios_present(loaded):
    net = _ds(loaded, "network.json")
    assert net.log_type is LogType.NETWORK
    big = loaded.scalars(select(LogEvent).where(
        LogEvent.dataset_id == net.id, LogEvent.bytes_sent > 500_000_000)).all()
    assert len(big) == 3 and {e.dst_ip for e in big} == {"203.0.113.9"}
    assert _count(loaded, net, src_ip="10.0.3.5") == 2
    sysd = _ds(loaded, "system.json")
    assert sysd.log_type is LogType.SYSTEM
    assert _count(loaded, sysd, username="dave") == 3
    assert _count(loaded, sysd, event_type="special_privileges_assigned") == 3
    ev = loaded.scalar(select(LogEvent).where(LogEvent.dataset_id == sysd.id, LogEvent.username == "dave",
                                              LogEvent.event_type == "sudo"))
    assert ev.raw["event_id"] == 4670 and "USER=root" in ev.message
