import pytest
from langchain_core.messages import BaseMessage  # noqa: F401  (ensures langchain installed)

from app.llm.schemas import IncidentAnalysis
from tests.conftest import make_settings
from app.main import create_app
from fastapi.testclient import TestClient

API = "/api/v1"


@pytest.fixture
def demo(client):
    r = client.post(f"{API}/demo/run")
    assert r.status_code == 200
    return r.json()


def test_demo_pipeline_end_to_end_and_idempotent(client, demo):
    assert demo["datasets"] == 4 and demo["new_incidents"] == 10 and demo["incidents_analysed"] == 10
    assert demo["analysis_mode"] == "mock"
    again = client.post(f"{API}/demo/run").json()
    assert again["new_incidents"] == 0 and again["new_detections"] == 0 and again["incidents_analysed"] == 0


def test_list_filters_and_sorting(client, demo):
    page = client.get(f"{API}/incidents").json()
    assert page["total"] == 10
    sev = [i["severity"] for i in page["items"]]
    assert sev == sorted(sev, key=["Critical", "High", "Medium", "Low"].index)
    crit = client.get(f"{API}/incidents?severity=Critical").json()
    assert crit["total"] == 3
    assert client.get(f"{API}/incidents?category=Reconnaissance").json()["total"] == 2
    assert client.get(f"{API}/incidents?q=203.0.113.50").json()["total"] == 1
    assert client.get(f"{API}/incidents?page_size=3&page=2").json()["items"].__len__() == 3
    assert client.get(f"{API}/incidents?severity=Bogus").status_code == 422


def test_incident_detail_has_everything(client, demo):
    inc = client.get(f"{API}/incidents/1").json()
    assert inc["public_id"] == "INC-0001"
    assert inc["analysis_mode"] == "mock" and inc["analysis"]["confidence"] in ("Low", "Medium", "High")
    assert "MOCK" in inc["analysis"]["attack_assessment"]
    assert inc["retrieved_sources"] and inc["recommended_response"]
    assert len(inc["detections"]) == 2 and inc["status_history"][0]["to_status"] == "Open"


def test_status_workflow_and_history(client, demo):
    r = client.patch(f"{API}/incidents/1/status", json={"status": "Investigating"}).json()
    assert r["status"] == "Investigating"
    client.patch(f"{API}/incidents/1/status", json={"status": "Investigating"})  # no-op
    r = client.patch(f"{API}/incidents/1/status", json={"status": "False Positive"}).json()
    assert [h["to_status"] for h in r["status_history"]] == ["Open", "Investigating", "False Positive"]
    assert client.patch(f"{API}/incidents/1/status", json={"status": "Nope"}).status_code == 422


def test_notes(client, demo):
    r = client.post(f"{API}/incidents/2/notes", json={"note": "  called the user  ", "author": "sam"})
    assert r.status_code == 201 and r.json()["note"] == "called the user"
    assert client.get(f"{API}/incidents/2").json()["notes"][0]["author"] == "sam"
    assert client.post(f"{API}/incidents/2/notes", json={"note": ""}).status_code == 422
    assert client.post(f"{API}/incidents/2/notes", json={"note": "x" * 5000}).status_code == 422


def test_not_found_and_validation(client, demo):
    for url in ("/incidents/9999", "/detections/9999"):
        r = client.get(API + url)
        assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"
    assert client.post(f"{API}/detections/run/9999").status_code == 404
    assert client.get(f"{API}/incidents/0").status_code == 422
    assert client.post(f"{API}/incidents/1/reports?format=docx").status_code == 422


def test_detections_api(client, demo):
    assert client.get(f"{API}/detections").json()["total"] == 12
    assert client.get(f"{API}/detections?rule_id=port_scan").json()["total"] == 2
    d = client.get(f"{API}/detections?src_ip=203.0.113.50").json()["items"][0]
    assert client.get(f"{API}/detections/{d['id']}").json()["evidence_event_ids"]
    rules = client.get(f"{API}/detections/rules").json()
    assert {r["id"] for r in rules} >= {"brute_force", "password_spraying", "port_scan", "unusual_traffic"}


def test_evidence_events_resolve(client, demo):
    d = client.get(f"{API}/detections?rule_id=unusual_traffic").json()["items"][0]
    ev = client.get(f"{API}/logs/datasets/{d['dataset_id']}/events/{d['evidence_event_ids'][0]}")
    assert ev.status_code == 200 and ev.json()["bytes_sent"] > 0


def test_chat_mock(client, demo):
    r = client.post(f"{API}/incidents/1/chat", json={"question": "Why this severity?"}).json()
    assert r["mode"] == "mock" and "Critical" in r["answer"]
    r = client.post(f"{API}/incidents/1/chat", json={"question": "what should I do next?"}).json()
    assert "Block the source IP" in r["answer"]
    assert client.post(f"{API}/incidents/1/chat", json={"question": ""}).status_code == 422
    assert client.post(f"{API}/incidents/1/chat", json={"question": "hi", "history": [{"role": "system", "content": "x"}]}).status_code == 422


def test_reports_md_and_pdf(client, demo):
    md = client.post(f"{API}/incidents/1/reports?format=md").json()
    r = client.get(f"{API}/incidents/1/reports/{md['id']}/download")
    assert r.status_code == 200 and "# Incident Report INC-0001" in r.text and "Detections" in r.text
    pdf = client.post(f"{API}/incidents/1/reports?format=pdf").json()
    r = client.get(f"{API}/incidents/1/reports/{pdf['id']}/download")
    assert r.content.startswith(b"%PDF") and r.headers["content-type"] == "application/pdf"
    assert len(client.get(f"{API}/incidents/1").json()["reports"]) == 2
    assert client.get(f"{API}/incidents/2/reports/{md['id']}/download").status_code == 404  # wrong incident


def test_report_path_traversal_blocked(client, demo, app):
    from app.models import Report

    rep = client.post(f"{API}/incidents/1/reports?format=md").json()
    s = app.state.session_factory()
    row = s.get(Report, rep["id"])
    row.content_path = "../../../etc/passwd"
    s.commit()
    assert client.get(f"{API}/incidents/1/reports/{rep['id']}/download").status_code == 404


def test_dashboard_and_knowledge(client, demo):
    s = client.get(f"{API}/dashboard/summary").json()
    assert s["totals"]["incidents"] == 10 and s["totals"]["critical_incidents"] == 3
    assert sum(x["value"] for x in s["severity_distribution"]) == 10
    assert s["detections_timeline"] and s["top_source_ips"][0]["src_ip"]
    one = client.get(f"{API}/dashboard/summary?dataset_id=1").json()
    assert one["totals"]["incidents"] == 5
    st = client.get(f"{API}/knowledge/stats").json()
    assert st["chunks"] >= 30 and st["mode"] == "mock"
    hits = client.get(f"{API}/knowledge/search?q=port scan reconnaissance").json()
    assert hits and "reconnaissance" in hits[0]["source"]


def test_rag_retrieval_matches_incident_type(client, demo):
    incs = client.get(f"{API}/incidents?category=Data Exfiltration").json()["items"]
    detail = client.get(f"{API}/incidents/{incs[0]['id']}").json()
    assert detail["retrieved_sources"][0]["source"] == "exfiltration_large_outbound_transfer.md"


def test_delete_dataset_cascades_to_incidents(client, demo):
    assert client.delete(f"{API}/logs/datasets/1").status_code == 204
    assert client.get(f"{API}/incidents").json()["total"] == 5
    assert client.get(f"{API}/detections?dataset_id=1").status_code == 404


# ---------------------------------------------------------------- Gemini path with a fake model
class FakeStructured:
    def __init__(self, fail):
        self.fail = fail

    def invoke(self, messages):
        if self.fail:
            raise TimeoutError("boom")
        self.messages = messages
        return IncidentAnalysis(
            summary="Gemini says: brute force.", what_happened="Gemini narrative.", attack_assessment="Likely compromise.",
            confidence="High", key_evidence=["25 failures"], mitre_techniques=["T1110"],
            false_positive_considerations=["typo"], recommended_actions=["Block IP", "Reset password"],
        )


class FakeLLM:
    def __init__(self, fail=False):
        self.fail = fail
        self.structured = FakeStructured(fail)

    def with_structured_output(self, schema):
        assert schema is IncidentAnalysis
        return self.structured

    def invoke(self, messages):
        if self.fail:
            raise TimeoutError("boom")
        return type("R", (), {"content": "Gemini chat answer"})()


@pytest.fixture
def gemini_client():
    s = make_settings(gemini_api_key="fake-key")
    app = create_app(s)
    with TestClient(app, raise_server_exceptions=False) as c:
        yield app, c


def test_gemini_analysis_and_chat_with_fake_model(gemini_client):
    app, c = gemini_client
    c.post(f"{API}/logs/demo")
    c.post(f"{API}/detections/run/1")
    app.state.llm_model = FakeLLM()
    inc = c.post(f"{API}/incidents/1/analyze").json()
    assert inc["analysis_mode"] == "gemini" and inc["analysis"]["summary"].startswith("Gemini says")
    assert inc["recommended_response"].startswith("1. Block IP")
    msgs = app.state.llm_model.structured.messages
    assert "UNTRUSTED" in msgs[0].content and "deterministic" in msgs[0].content.lower()
    chat = c.post(f"{API}/incidents/1/chat", json={"question": "explain"}).json()
    assert chat["mode"] == "gemini" and chat["answer"] == "Gemini chat answer"


def test_gemini_failure_falls_back_to_labelled_mock(gemini_client):
    app, c = gemini_client
    c.post(f"{API}/logs/demo")
    c.post(f"{API}/detections/run/1")
    app.state.llm_model = FakeLLM(fail=True)
    inc = c.post(f"{API}/incidents/1/analyze").json()
    assert inc["analysis_mode"] == "mock" and inc["analysis"]["recommended_actions"]
    chat = c.post(f"{API}/incidents/1/chat", json={"question": "what next?"}).json()
    assert chat["mode"] == "mock" and "unavailable" in chat["note"]
    assert "fake-key" not in str(inc) and "fake-key" not in str(chat)


def test_log_content_cannot_alter_detection(db, settings):
    """Prompt-injection text inside logs is only data; severity comes from rules alone."""
    from app.llm.context import build_context
    from app.models import Incident
    from app.services.detection_service import run_detection
    from app.services.ingestion_service import load_demo_datasets

    results = load_demo_datasets(db, settings)
    run_detection(db, results[0].dataset.id)
    inc = db.query(Incident).first()
    ctx = build_context(db, inc)
    assert ctx["severity"] == inc.severity.value
