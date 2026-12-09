"""Oracle tests: the seeded scenarios in data/sample_logs/manifest.json must be detected,
and the deliberate false-positive / boundary cases must NOT be."""
import pytest
from sqlalchemy import select

from app.models import Detection, Incident
from app.services.detection_service import run_detection
from app.services.ingestion_service import load_demo_datasets


@pytest.fixture
def demo(db, settings):
    results = load_demo_datasets(db, settings)
    ids = {r.dataset.log_type.value: r.dataset.id for r in results}
    for i in ids.values():
        run_detection(db, i)
    dets = list(db.scalars(select(Detection)))
    return db, ids, dets


def find(dets, rule, **kw):
    return [d for d in dets if d.rule_id == rule and all(getattr(d, k) == v for k, v in kw.items())]


def test_brute_force_critical_when_followed_by_success(demo):
    _, _, dets = demo
    (d,) = find(dets, "brute_force", src_ip="203.0.113.50", username="admin")
    assert d.severity.value == "Critical" and d.base_severity.value == "High"
    assert d.observed["failures"] == 25 and d.observed["followed_by_success"] is True
    assert [s["step"] for s in d.severity_calculation] == ["base", "escalation"]
    assert len(d.evidence_event_ids) == 26  # 25 failures + the success


def test_boundary_nine_failures_is_not_brute_force(demo):
    _, _, dets = demo
    assert not find(dets, "brute_force", src_ip="192.0.2.44")
    assert find(dets, "repeated_failed_login", src_ip="192.0.2.44", username="svc_backup")


def test_repeated_failed_login_internal_user(demo):
    _, _, dets = demo
    (d,) = find(dets, "repeated_failed_login", src_ip="10.0.1.12", username="bob")
    assert d.severity.value == "Medium"
    (s,) = find(dets, "success_after_failures", src_ip="10.0.1.12")
    assert s.severity.value == "Medium"  # internal source => lower base severity


def test_password_spraying(demo):
    _, _, dets = demo
    (d,) = find(dets, "password_spraying", src_ip="198.51.100.23")
    assert d.observed["distinct_users"] == 8
    assert not find(dets, "brute_force", src_ip="198.51.100.23")


def test_unusual_auth_carol(demo):
    _, _, dets = demo
    (d,) = find(dets, "unusual_auth", username="carol")
    assert d.src_ip == "192.0.2.99"
    assert not find(dets, "unusual_auth", username="admin")  # admin's off-hours success is explained by brute force


def test_benign_auth_cases_not_flagged(demo):
    _, _, dets = demo
    assert not [d for d in dets if d.username in ("alice",) and d.rule_id != "password_spraying"]
    assert not find(dets, "repeated_failed_login", username="carol")


def test_port_scan_and_sweep(demo):
    _, _, dets = demo
    (v,) = find(dets, "port_scan", src_ip="203.0.113.77")
    assert v.observed["scan_type"] == "vertical" and v.observed["distinct"] == 40
    (h,) = find(dets, "port_scan", src_ip="203.0.113.88")
    assert h.observed["scan_type"] == "horizontal" and h.observed["distinct"] == 12


def test_firewall_false_positives_not_flagged(demo):
    _, _, dets = demo
    assert not [d for d in dets if d.src_ip in ("10.0.1.5", "10.0.1.6")]


def test_suspicious_ip(demo):
    _, _, dets = demo
    (d,) = find(dets, "suspicious_ip", src_ip="198.51.100.200")
    assert d.observed["denies"] == 30 and d.observed["ports"] == [3389]


def test_exfiltration_and_internal_backup(demo):
    _, _, dets = demo
    (d,) = find(dets, "unusual_traffic", src_ip="10.0.1.34")
    assert d.severity.value == "Critical" and d.observed["total_bytes_sent"] == 1_935_000_000
    assert not [x for x in dets if x.src_ip == "10.0.3.5"]


def test_privilege_escalation(demo):
    _, _, dets = demo
    (d,) = find(dets, "privilege_escalation", username="dave")
    assert d.severity.value == "Critical"
    assert set(d.observed["actions"]) == {"sudo_to_root", "account_created", "privileged_group_added"}
    assert not find(dets, "privilege_escalation", username="admin")
    assert not find(dets, "privilege_escalation", username="SYSTEM")


def test_every_detection_is_explainable(demo):
    _, _, dets = demo
    assert dets
    for d in dets:
        assert d.reasoning and d.evidence_event_ids and d.threshold and d.observed
        assert d.severity_calculation[0]["step"] == "base"
        assert d.severity_calculation[-1]["severity"] == d.severity.value
        assert d.mitre_hints


def test_detection_is_idempotent(demo):
    db, ids, dets = demo
    again = run_detection(db, ids["auth"])
    assert again.new_detections == 0 and again.new_incidents == 0
    assert db.query(Detection).count() == len(dets)


def test_correlation_groups_by_category_and_source(demo):
    db, _, _ = demo
    inc = db.scalar(select(Incident).where(Incident.source_ip == "203.0.113.50"))
    assert {d.rule_id for d in inc.detections} == {"brute_force", "success_after_failures"}
    assert inc.severity.value == "Critical" and inc.category == "Credential Access"
    assert inc.status_history[0].to_status.value == "Open"
    # user-based incident (no IP)
    priv = db.scalar(select(Incident).where(Incident.category == "Privilege Escalation"))
    assert priv.source_ip is None and "dave" in priv.description


def test_rules_ignore_other_log_types(db, settings):
    results = load_demo_datasets(db, settings)
    net = next(r.dataset for r in results if r.dataset.log_type.value == "network")
    run_detection(db, net.id)
    rules = {d.rule_id for d in db.scalars(select(Detection).where(Detection.dataset_id == net.id))}
    assert rules == {"unusual_traffic"}
