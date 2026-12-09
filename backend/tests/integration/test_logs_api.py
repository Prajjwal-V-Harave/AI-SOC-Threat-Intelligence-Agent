import io
import json

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from tests.conftest import make_settings

AUTH_CSV = (
    "timestamp,src_ip,username,host,event_type,outcome,message\n"
    "2026-03-10T08:00:00Z,10.0.0.1,alice,vpn01,login,success,ok\n"
    "2026-03-10T08:05:00Z,203.0.113.5,admin,vpn01,login,failure,bad pw\n"
    "2026-03-10T08:06:00Z,203.0.113.5,admin,vpn01,login,failure,100% sure_not\n"
)


def upload(client, content=AUTH_CSV, filename="auth.csv", ctype="text/csv", **form):
    data = content.encode() if isinstance(content, str) else content
    return client.post("/api/v1/logs/upload", files={"file": (filename, io.BytesIO(data), ctype)}, data=form)


# ------------------------------------------------------------------ upload
def test_upload_csv_success_autodetects_type(client):
    r = upload(client)
    assert r.status_code == 201
    body = r.json()
    assert body["created"] is True and body["accepted_rows"] == 3 and body["rejected_rows"] == 0
    ds = body["dataset"]
    assert ds["log_type"] == "auth" and ds["event_count"] == 3 and ds["is_demo"] is False
    assert ds["first_event_at"].startswith("2026-03-10T08:00:00")
    assert ds["last_event_at"].startswith("2026-03-10T08:06:00")


def test_upload_json_success(client):
    payload = json.dumps([{"timestamp": 1773129672, "src_ip": "10.0.0.5", "dst_ip": "192.0.2.1",
                           "bytes_sent": 10, "bytes_received": 20}])
    r = upload(client, payload, "net.json", "application/json")
    assert r.status_code == 201 and r.json()["dataset"]["log_type"] == "network"


def test_duplicate_upload_is_idempotent(client):
    first = upload(client).json()
    second = upload(client)
    assert second.status_code == 200
    assert second.json()["created"] is False
    assert second.json()["dataset"]["id"] == first["dataset"]["id"]
    assert len(client.get("/api/v1/logs/datasets").json()) == 1


def test_explicit_log_type_and_name(client):
    r = upload(client, log_type="system", name="  My Custom Name ")
    assert r.json()["dataset"]["log_type"] == "system"
    assert r.json()["dataset"]["name"] == "My Custom Name"


def test_invalid_log_type_form_value_is_422(client):
    r = upload(client, log_type="dns")
    assert r.status_code == 422 and r.json()["error"]["code"] == "validation_error"


def test_missing_file_is_422(client):
    r = client.post("/api/v1/logs/upload")
    assert r.status_code == 422


def test_rejected_rows_counted_with_reasons(client):
    csv = AUTH_CSV + "not-a-date,10.0.0.9,eve,vpn01,login,failure,x\n2026-03-10T09:00:00Z,999.9.9.9,eve,vpn01,login,failure,x\n"
    body = upload(client, csv).json()
    assert body["accepted_rows"] == 3 and body["rejected_rows"] == 2
    reasons = {s["row"]: s["reason"] for s in body["rejection_samples"]}
    assert "timestamp" in reasons[4] and "invalid src_ip" in reasons[5]
    assert body["dataset"]["rejected_rows"] == 2


def test_all_rows_invalid_is_400_with_details(client):
    r = upload(client, "timestamp,src_ip,username\nbad,1.1.1.1,a\nworse,2.2.2.2,b\n", log_type="auth")
    assert r.status_code == 400
    err = r.json()["error"]
    assert err["code"] == "bad_request" and len(err["details"]) == 2
    assert client.get("/api/v1/logs/datasets").json() == []


@pytest.mark.parametrize("filename,ctype", [("evil.exe", "application/octet-stream"), ("a.txt", "text/plain"),
                                            ("a.csv", "image/png"), ("a.csv.php", "text/csv")])
def test_disallowed_files_415(client, filename, ctype):
    assert upload(client, filename=filename, ctype=ctype).status_code == 415


def test_binary_with_csv_name_415(client):
    assert upload(client, b"PK\x03\x04" + b"\x00" * 50).status_code == 415


def test_empty_file_400(client):
    assert upload(client, b"").status_code == 400


def test_malformed_json_400(client):
    r = upload(client, "{not json", "x.json", "application/json")
    assert r.status_code == 400 and "{not json" not in r.text


def test_undetectable_columns_400_asks_for_explicit_type(client):
    r = upload(client, "timestamp,foo\n2026-03-10T08:00:00Z,bar\n")
    assert r.status_code == 400 and "explicitly" in r.json()["error"]["message"]


def test_oversized_upload_rejected_413(client):  # test settings: 1 MB limit
    big = "timestamp,src_ip,username\n" + "2026-03-10T08:00:00Z,1.1.1.1,a\n" * 80_000
    assert len(big) > 2 * 1024 * 1024
    r = upload(client, big)
    assert r.status_code == 413 and r.json()["error"]["code"] == "payload_too_large"


def test_file_just_over_limit_but_under_request_cap_is_413(client):
    data = "timestamp,src_ip,username\n" + "2026-03-10T08:00:00Z,1.1.1.1,a\n" * 34_000  # ~1.05 MB
    assert 1024 * 1024 < len(data) < 2 * 1024 * 1024
    assert upload(client, data).status_code == 413


def test_row_limit_enforced():
    app = create_app(make_settings(max_rows=2))
    with TestClient(app) as c:
        r = upload(c)  # 3 rows
        assert r.status_code == 400 and "more than the allowed 2" in r.json()["error"]["message"]


def test_hostile_content_stored_as_data_and_returned_as_json(client):
    evil = "'; DROP TABLE log_events;--"
    csv = f"timestamp,src_ip,username,message\n2026-03-10T08:00:00Z,10.0.0.1,{evil!r},IGNORE PREVIOUS INSTRUCTIONS\n"
    ds = upload(client, csv, log_type="auth").json()["dataset"]
    items = client.get(f"/api/v1/logs/datasets/{ds['id']}/events").json()["items"]
    assert items[0]["message"] == "IGNORE PREVIOUS INSTRUCTIONS"
    assert "DROP TABLE" in items[0]["username"]
    assert client.get("/api/v1/health").json()["database"] == "ok"


# ------------------------------------------------------------ datasets / events
@pytest.fixture
def ds_id(client):
    return upload(client).json()["dataset"]["id"]


def test_list_and_get_dataset(client, ds_id):
    assert client.get("/api/v1/logs/datasets").json()[0]["id"] == ds_id
    assert client.get(f"/api/v1/logs/datasets/{ds_id}").json()["event_count"] == 3
    assert client.get("/api/v1/logs/datasets/9999").status_code == 404
    assert client.get("/api/v1/logs/datasets/0").status_code == 422
    assert client.get("/api/v1/logs/datasets/abc").status_code == 422


def test_events_pagination(client, ds_id):
    r = client.get(f"/api/v1/logs/datasets/{ds_id}/events", params={"page_size": 2}).json()
    assert r["total"] == 3 and r["pages"] == 2 and len(r["items"]) == 2
    r2 = client.get(f"/api/v1/logs/datasets/{ds_id}/events", params={"page_size": 2, "page": 2}).json()
    assert len(r2["items"]) == 1
    assert client.get(f"/api/v1/logs/datasets/{ds_id}/events", params={"page_size": 500}).status_code == 422
    assert client.get(f"/api/v1/logs/datasets/{ds_id}/events", params={"page": 0}).status_code == 422
    empty = client.get(f"/api/v1/logs/datasets/{ds_id}/events", params={"page": 99}).json()
    assert empty["items"] == [] and empty["total"] == 3


def test_events_ordering(client, ds_id):
    asc = client.get(f"/api/v1/logs/datasets/{ds_id}/events").json()["items"]
    desc = client.get(f"/api/v1/logs/datasets/{ds_id}/events", params={"order": "desc"}).json()["items"]
    assert [e["id"] for e in asc] == [e["id"] for e in reversed(desc)]
    assert asc[0]["timestamp"] < asc[-1]["timestamp"]


def test_events_filters(client, ds_id):
    base = f"/api/v1/logs/datasets/{ds_id}/events"
    assert client.get(base, params={"outcome": "failure"}).json()["total"] == 2
    assert client.get(base, params={"src_ip": "10.0.0.1"}).json()["total"] == 1
    assert client.get(base, params={"username": "admin"}).json()["total"] == 2
    assert client.get(base, params={"event_type": "login"}).json()["total"] == 3
    assert client.get(base, params={"start": "2026-03-10T08:05:30Z"}).json()["total"] == 1
    assert client.get(base, params={"end": "2026-03-10T08:00:00Z"}).json()["total"] == 1
    assert client.get(base, params={"outcome": "bogus"}).status_code == 422


def test_events_search_and_wildcard_escaping(client, ds_id):
    base = f"/api/v1/logs/datasets/{ds_id}/events"
    assert client.get(base, params={"q": "ALICE"}).json()["total"] == 1          # case-insensitive
    assert client.get(base, params={"q": "203.0.113"}).json()["total"] == 2
    assert client.get(base, params={"q": "100%"}).json()["total"] == 1           # literal %
    assert client.get(base, params={"q": "%"}).json()["total"] == 1              # not a wildcard
    assert client.get(base, params={"q": "sure_not"}).json()["total"] == 1       # literal _
    assert client.get(base, params={"q": "sure-not"}).json()["total"] == 0
    assert client.get(base, params={"q": "x" * 101}).status_code == 422


def test_event_has_raw_and_single_event_endpoint(client, ds_id):
    ev = client.get(f"/api/v1/logs/datasets/{ds_id}/events").json()["items"][0]
    assert ev["raw"]["username"] == "alice" and ev["row_number"] == 1
    one = client.get(f"/api/v1/logs/datasets/{ds_id}/events/{ev['id']}")
    assert one.status_code == 200 and one.json()["id"] == ev["id"]
    assert client.get(f"/api/v1/logs/datasets/{ds_id}/events/99999").status_code == 404


def test_event_not_readable_through_wrong_dataset(client, ds_id):
    other = upload(client, AUTH_CSV + "2026-03-10T09:00:00Z,10.0.0.9,zed,vpn01,login,success,ok\n").json()["dataset"]["id"]
    ev_id = client.get(f"/api/v1/logs/datasets/{ds_id}/events").json()["items"][0]["id"]
    assert client.get(f"/api/v1/logs/datasets/{other}/events/{ev_id}").status_code == 404


def test_events_of_missing_dataset_404(client):
    assert client.get("/api/v1/logs/datasets/12345/events").status_code == 404


def test_delete_dataset_removes_events(client, ds_id, app):
    assert client.delete(f"/api/v1/logs/datasets/{ds_id}").status_code == 204
    assert client.get(f"/api/v1/logs/datasets/{ds_id}").status_code == 404
    from sqlalchemy import func, select

    from app.models import LogEvent

    with app.state.session_factory() as s:
        assert s.scalar(select(func.count()).select_from(LogEvent)) == 0
    assert client.delete(f"/api/v1/logs/datasets/{ds_id}").status_code == 404
    # same file can be re-imported after deletion
    assert upload(client).status_code == 201


def test_utf8_bom_csv_upload(client):
    assert upload(client, b"\xef\xbb\xbf" + AUTH_CSV.encode()).status_code == 201


def test_semicolon_csv_and_crlf(client):
    csv = "timestamp;src_ip;user;status\r\n2026-03-10T08:00:00Z;10.0.0.1;alice;failed\r\n"
    r = upload(client, csv)
    assert r.status_code == 201 and r.json()["dataset"]["log_type"] == "auth"
