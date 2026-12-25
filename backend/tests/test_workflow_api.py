import time

import pytest
from starlette.websockets import WebSocketDisconnect

from tests.conftest import ssh_lines

ATTACK = ssh_lines("203.0.113.5", 12, success=True)


def test_ingestion_report_and_duplicates(admin):
    text = ATTACK + "garbage line\n"
    job = admin.upload(text)
    assert job["status"] == "completed" and job["detected_format"] == "auth"
    assert (job["total_records"], job["accepted"], job["duplicates"], job["invalid"]) == (14, 13, 0, 1)
    assert job["report"]["error_samples"] == [{"line": 14, "reason": "not a syslog line"}]
    again = admin.upload(text)
    assert (again["accepted"], again["duplicates"], again["invalid"]) == (0, 13, 1)
    assert admin.call("GET", f"{admin.ws}/events")["total"] == 13


def test_detection_is_idempotent_and_alerts(admin):
    assert admin.upload(ATTACK)["report"]["detection"]["findings"] == 1
    [finding] = admin.call("GET", f"{admin.ws}/findings")["items"]
    assert (finding["severity"], finding["status"], finding["entity"]) == ("high", "new", "203.0.113.5")
    assert len(admin.call("GET", f"{admin.ws}/findings/{finding['id']}/events")) == 13
    note = admin.call("GET", f"{admin.org}/notifications")
    assert note["unread"] == 1 and note["items"][0]["severity"] == "high"

    admin.call("PATCH", f"{admin.ws}/findings/{finding['id']}", json={"status": "false_positive"})
    admin.call("POST", f"{admin.ws}/detections/run", 202)
    [same] = admin.call("GET", f"{admin.ws}/findings")["items"]
    assert (same["id"], same["status"]) == (finding["id"], "false_positive")
    # More of the same burst extends the finding instead of adding another.
    admin.upload(ssh_lines("203.0.113.5", 10, start=14))
    [grown] = admin.call("GET", f"{admin.ws}/findings")["items"]
    assert grown["event_count"] == 22 and grown["status"] == "false_positive"


def test_thresholds_apply(admin):
    rules = {r["type"]: r for r in admin.call("GET", f"{admin.org}/rules")}
    assert len(rules) == 7
    url = f"{admin.org}/rules/{rules['failed_logins']['id']}"
    admin.call("PATCH", url, 422, json={"params": {"threshold": 0}})
    assert admin.call("PATCH", url, json={"params": {"threshold": 50}})["params"]["window_minutes"] == 10
    assert admin.upload(ATTACK)["report"]["detection"]["findings"] == 0
    admin.call("DELETE", url, 409)
    custom = admin.call("POST", f"{admin.org}/rules", 201, json={
        "type": "failed_logins", "name": "Strict", "severity": "critical", "params": {"threshold": 3}})
    admin.call("POST", f"{admin.ws}/detections/run", 202)
    assert admin.call("GET", f"{admin.ws}/findings")["items"][0]["severity"] == "critical"
    admin.call("DELETE", f"{admin.org}/rules/{custom['id']}", 204)
    assert admin.call("GET", f"{admin.ws}/findings")["total"] == 1, "history survives rule deletion"


@pytest.mark.parametrize(("content", "name", "code"), [
    (b"x", "run.exe", 415), (b"", "a.log", 422), (b"a" * 1_100_000, "a.log", 413), (b"a" * 1_048_577, "a.log", 413)])
def test_upload_limits(admin, content, name, code):
    admin.upload(content, name, expect=code)
    assert admin.call("GET", f"{admin.ws}/ingestions")["total"] == 0


def test_upload_problems_are_reported(admin):
    from app.core.config import get_settings

    assert "binary" in admin.upload(b"MZ\x00\x00", "a.log")["error"]
    assert "No record" in admin.upload("nope\n", format="auth")["error"]
    assert admin.upload(ATTACK, "../../etc/passwd.log")["filename"] == "passwd.log"
    admin.upload(ATTACK, expect=422, timezone="Mars/Base")
    assert list(get_settings().upload_dir.iterdir()) == [], "uploads are deleted after processing"


def test_json_body_limit(client):
    r = client.post("/api/auth/login", content=b"{" + b" " * 1_100_000, headers={"Content-Type": "application/json"})
    assert r.status_code == 413


def test_event_filters(admin):
    admin.upload(ATTACK + ssh_lines("198.51.100.1", 2, user="amy"))

    def total(query):
        return admin.call("GET", f"{admin.ws}/events?{query}")["total"]

    assert total("src_ip=203.0.113.5") == 13 and total("username=amy") == 2 and total("outcome=success") == 1
    assert total("q=Accepted") == 1 and total("q=%25") == 0, "wildcards are literal"
    assert total("start=2026-11-10T03:00:12Z") == 1
    admin.call("GET", f"{admin.ws}/events?src_ip=203", 422)
    event = admin.call("GET", f"{admin.ws}/events?outcome=success")["items"][0]
    admin.call("PATCH", f"{admin.ws}/events/{event['id']}", json={"status": "confirmed"})
    assert total("status=confirmed") == 1
    assert len(admin.call("GET", f"{admin.ws}/events/around/{event['id']}")) == 13


def test_incident_lifecycle(admin, analyst):
    admin.upload(ATTACK)
    [finding] = admin.call("GET", f"{admin.ws}/findings")["items"]
    event = admin.call("GET", f"{admin.ws}/events")["items"][0]
    incident = admin.call("POST", f"{admin.ws}/incidents", 201, json={
        "title": "Guessing <b>root</b> & co", "severity": "high", "assignee_id": analyst.id,
        "finding_ids": [finding["id"]], "event_ids": [event["id"]]})
    url = f"{admin.ws}/incidents/{incident['id']}"
    assert incident["number"] == 1 and incident["findings"][0]["status"] == "investigating"
    assert analyst.call("GET", f"{analyst.org}/notifications")["items"][0]["kind"] == "assignment"

    analyst.call("PATCH", url, 409, json={"status": "resolved", "resolution": "x"})
    analyst.call("PATCH", url, json={"status": "investigating"})
    analyst.call("POST", f"{url}/notes", 201, json={"body": "Checked the host\n<script>"})
    analyst.call("PATCH", url, 422, json={"status": "resolved"})
    done = analyst.call("PATCH", url, json={"status": "resolved", "resolution": "Password rotated"})
    assert done["resolved_at"] and done["allowed_statuses"] == ["investigating"]
    reopened = analyst.call("PATCH", url, json={"status": "investigating"})
    assert reopened["resolved_at"] is None
    assert [h["new_value"] for h in reopened["history"] if h["field"] == "status"] == [
        "investigating", "resolved", "investigating"]

    pdf = admin.call("GET", f"{url}/report")
    assert pdf.content.startswith(b"%PDF") and "INC-1.pdf" in pdf.headers["content-disposition"]
    assert admin.call("GET", f"{url}/report?format=json")["incident"]["number"] == 1
    admin.call("DELETE", f"{url}/events/{event['id']}")
    assert admin.call("DELETE", f"{url}/findings/{finding['id']}")["findings"] == []
    actions = {a["action"] for a in admin.call("GET", f"{admin.org}/audit")["items"]}
    assert {"incident.created", "incident.updated", "incident.exported", "ingestion.uploaded"} <= actions


def test_tenant_isolation(admin, outsider):
    """Every read and write aimed at another tenant answers 404 or a refusal, never data."""
    admin.upload(ATTACK)
    finding = admin.call("GET", f"{admin.ws}/findings")["items"][0]
    event = admin.call("GET", f"{admin.ws}/events")["items"][0]
    incident = admin.call("POST", f"{admin.ws}/incidents", 201, json={"title": "t", "severity": "low"})
    rule = admin.call("GET", f"{admin.org}/rules")[0]
    paths = [f"{admin.org}", f"{admin.org}/members", f"{admin.org}/rules", f"{admin.org}/notifications",
             f"{admin.org}/audit", *(f"{admin.ws}/{p}" for p in (
                 "events", "findings", "incidents", "dashboard", "ingestions", "models"))]
    for path in paths:
        outsider.call("GET", path, 404)
    # Own organization combined with someone else's workspace.
    outsider.call("GET", f"{outsider.org}/workspaces/{admin.ws_id}/events", 404)
    # Own workspace combined with someone else's object ids.
    for method, path, body in (
        ("GET", f"findings/{finding['id']}", None), ("PATCH", f"findings/{finding['id']}", {"status": "resolved"}),
        ("PATCH", f"events/{event['id']}", {"status": "resolved"}), ("GET", f"events/around/{event['id']}", None),
        ("GET", f"incidents/{incident['id']}", None), ("GET", f"incidents/{incident['id']}/report", None),
    ):
        outsider.call(method, f"{outsider.ws}/{path}", 404, json=body)
    outsider.call("PATCH", f"{outsider.org}/rules/{rule['id']}", 404, json={"enabled": False})
    for evidence in ({"finding_ids": [finding["id"]]}, {"event_ids": [event["id"]]}, {"assignee_id": admin.id}):
        outsider.call("POST", f"{outsider.ws}/incidents", 422, json={"title": "t", "severity": "low"} | evidence)
    assert outsider.call("GET", f"{outsider.ws}/events")["total"] == 0


def test_every_scoped_route_requires_sign_in(client, admin):
    checked = 0
    for path, methods in client.get("/api/openapi.json").json()["paths"].items():
        if "{org_id}" not in path:
            continue
        url = path.replace("{org_id}", admin.org_id).replace("{workspace_id}", admin.ws_id)
        url = url.replace("{event_id}", "1")
        for name in ("user_id", "invitation_id", "rule_id", "finding_id", "incident_id", "model_id", "job_id",
                     "notification_id"):
            url = url.replace(f"{{{name}}}", admin.id)
        for method in methods:
            assert client.request(method, url).status_code == 401, f"{method} {path}"
            checked += 1
    assert checked > 35


def _quiet_traffic() -> str:
    lines = []
    for hour in range(48):
        for host in range(5):
            for n in range(3 + (hour + host) % 4):
                lines.append(f'10.0.0.{host} - - [{8 + hour // 24:02d}/Nov/2026:{hour % 24:02d}:{n * 7:02d}:00 +0000] '
                             f'"GET /page{n} HTTP/1.1" 200 {500 + n}')
    return "\n".join(lines) + "\n"


def test_model_lifecycle(admin, analyst):
    admin.call("POST", f"{admin.ws}/models/train", 202, json={})
    failed = admin.call("GET", f"{admin.ws}/models")[0]
    assert failed["status"] == "failed" and "Import events" in failed["error"]

    admin.upload(_quiet_traffic(), "access.log")
    admin.call("POST", f"{admin.ws}/models/train", 202, json={"n_estimators": 50})
    model = admin.call("GET", f"{admin.ws}/models")[0]
    assert (model["version"], model["status"]) == (2, "active"), model["error"]
    assert model["metrics"]["windows"] == 240
    job = admin.upload(ATTACK)
    assert job["report"]["detection"]["from_model"] == 1 and job["report"]["detection"]["model_version"] == 2
    [anomaly] = admin.call("GET", f"{admin.ws}/findings?kind=anomaly&q=203.0.113.5")["items"]
    assert anomaly["severity"] in ("low", "medium") and "does not mean malicious" in anomaly["description"]
    url = f"{admin.ws}/models/{model['id']}"
    top = admin.call("GET", f"{url}/scores")["items"][0]
    assert top["src_ip"] == "203.0.113.5" and top["is_anomaly"]

    admin.call("PATCH", f"{admin.ws}/findings/{anomaly['id']}", json={"status": "confirmed"})
    admin.call("PATCH", url, json={"threshold": 0.99})
    after = admin.call("GET", f"{admin.ws}/models")[0]
    assert after["threshold"] == 0.99 and after["triage"]["reviewed_precision"] == 1
    assert admin.call("GET", f"{url}/scores?only_anomalies=true")["total"] == 0
    analyst.call("PATCH", url, 403, json={"threshold": 0.5})

    admin.call("POST", f"{admin.ws}/models/train", 202, json={"n_estimators": 50, "activate": True})
    newest, older = admin.call("GET", f"{admin.ws}/models")[:2]
    assert (newest["status"], older["status"]) == ("active", "ready")
    assert newest["metrics"]["excluded_windows"] == 1, "confirmed activity is not learned as normal"
    assert admin.call("POST", f"{url}/activate")["status"] == "active"


def test_dashboard_matches_stored_rows(admin):
    assert admin.call("GET", f"{admin.ws}/dashboard")["empty"]
    admin.upload(_quiet_traffic() , "access.log")
    admin.upload(ATTACK)
    d = admin.call("GET", f"{admin.ws}/dashboard?days=0")
    events = admin.call("GET", f"{admin.ws}/events")["total"]
    assert d["totals"]["events"] == events == sum(p["events"] for p in d["trend"])
    assert d["totals"]["failed_logins"] == 12 == sum(p["failed_logins"] for p in d["trend"])
    assert d["totals"]["findings"] == 1 == sum(s["count"] for s in d["severity"])
    assert d["model"] is None and d["previous"] is None
    assert sum(s["events"] for s in d["top_sources"]) == events
    day = admin.call("GET", f"{admin.ws}/dashboard?days=1")
    assert day["previous"]["complete"] and day["previous"]["events"] > 0
    assert day["totals"]["events"] == sum(p["events"] for p in day["trend"])


def test_overview_names_accounts(admin, outsider):
    assert admin.call("GET", f"{admin.ws}/overview")["events"] == 0
    guessing = admin.upload(ATTACK, "guessing.log")
    quiet = admin.upload(ssh_lines("198.51.100.1", 2, user="amy") + ssh_lines("198.51.100.2", 1, 5, "amy"), "amy.log")
    d = admin.call("GET", f"{admin.ws}/overview?days=0")
    assert (d["attempts"], d["failed"], d["accounts_failed"]) == (16, 15, 2)
    assert d["failed"] == admin.call("GET", f"{admin.ws}/dashboard?days=0")["totals"]["failed_logins"]
    root, amy = d["accounts"]
    assert (root["username"], root["failed"], root["succeeded"], root["top_address"]) == ("root", 12, 1, "203.0.113.5")
    assert root["entered_after_failures"]["failures"] == 12
    assert (amy["failed"], amy["addresses"], amy["top_address_failed"]) == (3, 2, 2)
    assert amy["entered_after_failures"] is None
    assert d["to_review"] == 1

    assert sum(p["failed"] for p in d["trend"]["points"]) == sum(c["failed"] for c in d["heatmap"]) == 15
    assert d["heatmap"] == [{"weekday": 1, "hour": 3, "failed": 15}]
    tokyo = admin.call("GET", f"{admin.ws}/overview?days=0&timezone=Asia/Tokyo")["heatmap"]
    assert tokyo == [{"weekday": 1, "hour": 12, "failed": 15}]
    admin.call("GET", f"{admin.ws}/overview?timezone=../etc/passwd", 422)
    assert d["sources"][0] == {"src_ip": "203.0.113.5", "failed": 12, "accounts": 1}
    assert (d["files"], d["files_failed"], d["previous_failed"]) == (2, 0, None)
    assert sum(s["count"] for s in d["severity"]) >= d["to_review"]

    one = admin.call("GET", f"{admin.ws}/overview?file_id={quiet['id']}")
    assert [a["username"] for a in one["accounts"]] == ["amy"] and one["to_review"] == 0
    assert admin.call("GET", f"{admin.ws}/overview?file_id={guessing['id']}")["to_review"] == 1
    detail = admin.call("GET", f"{admin.ws}/overview/account?username=amy&days=0")
    assert [(a["src_ip"], a["failed"]) for a in detail["addresses"]] == [("198.51.100.1", 2), ("198.51.100.2", 1)]
    assert detail["files"][0]["filename"] == "amy.log" and detail["busiest_hours"][0]["failed"] == 3
    listed = admin.call("GET", f"{admin.ws}/overview/files?sort=failed")["items"]
    assert [(f["filename"], f["failed_logins"], f["accounts_failed"]) for f in listed] == [
        ("guessing.log", 12, 1), ("amy.log", 3, 1)]
    outsider.call("GET", f"{outsider.ws}/overview?file_id={guessing['id']}", 404)
    outsider.call("GET", f"{outsider.ws}/overview/account?username=root", 404)
    outsider.call("DELETE", f"{outsider.ws}/ingestions/{guessing['id']}", 404)


def test_deleting_a_file(admin, analyst):
    job = admin.upload(ATTACK)
    other = admin.upload(ssh_lines("198.51.100.1", 6, user="amy"))
    url = f"{admin.ws}/ingestions/{job['id']}"
    analyst.call("DELETE", url, 403)
    finding = admin.call("GET", f"{admin.ws}/findings?q=203.0.113.5")["items"][0]
    incident = admin.call("POST", f"{admin.ws}/incidents", 201, json={
        "title": "t", "severity": "low", "finding_ids": [finding["id"]]})
    admin.call("DELETE", url, 409)
    admin.call("DELETE", f"{admin.ws}/incidents/{incident['id']}/findings/{finding['id']}")
    admin.call("PATCH", f"{admin.ws}/findings/{finding['id']}", json={"status": "new"})
    assert admin.call("DELETE", url) == {"events": 13, "findings": 1}
    admin.call("GET", url, 404)
    assert admin.call("GET", f"{admin.ws}/events")["total"] == 6
    assert admin.call("GET", f"{admin.ws}/findings")["total"] == 1, "findings of other files stay"
    assert admin.call("GET", f"{admin.ws}/ingestions")["items"][0]["id"] == other["id"]
    assert admin.upload(ATTACK)["accepted"] == 13, "a deleted file can be imported again"


def test_deleting_one_of_two_files_behind_a_finding(admin):
    first = admin.upload(ssh_lines("203.0.113.5", 120), "first.log")
    second = admin.upload(ssh_lines("203.0.113.5", 40, start=120), "second.log")
    finding = admin.call("GET", f"{admin.ws}/findings?kind=rule")["items"][0]
    assert finding["event_count"] > len(finding["evidence"]["event_ids"]), "the evidence list is cut off"
    for job in (first, second):
        assert admin.call("GET", f"{admin.ws}/overview?file_id={job['id']}")["to_review"] >= 1
    assert admin.call("DELETE", f"{admin.ws}/ingestions/{first['id']}")["findings"] == 0
    admin.call("DELETE", f"{admin.ws}/ingestions/{second['id']}")
    assert admin.call("GET", f"{admin.ws}/findings")["total"] == 0


def test_websocket(client, admin, outsider):
    with client.websocket_connect("/api/ws") as ws:
        ws.send_json({"token": admin.token, "org_id": admin.org_id})
        assert ws.receive_json()["type"] == "ready"
        outsider.upload(ATTACK)
        admin.upload(ATTACK)
        seen = []
        while "notifications" not in seen:
            message = ws.receive_json()
            assert message["workspace_id"] in (admin.ws_id, None)
            seen.append(message["type"])
        assert {"ingestion", "findings"} <= set(seen)
    for hello in ({"token": outsider.token, "org_id": admin.org_id}, {"token": "x", "org_id": admin.org_id}, {}):
        with client.websocket_connect("/api/ws") as ws:
            ws.send_json(hello)
            with pytest.raises(WebSocketDisconnect) as closed:
                ws.receive_json()
            assert closed.value.code == 4401
    with client.websocket_connect("/api/ws", headers={"Origin": "https://evil.example"}) as ws:
        with pytest.raises(WebSocketDisconnect):
            ws.receive_json()


def test_interrupted_work_is_recovered(admin):
    from app.db import session_scope
    from app.models import IngestionJob
    from app.tasks import recover

    job = admin.upload(ATTACK)
    with session_scope() as db:
        db.get(IngestionJob, job["id"]).status = "processing"
    time.sleep(0.01)
    recover.run(0)
    assert admin.call("GET", f"{admin.ws}/ingestions/{job['id']}")["status"] == "failed"


def test_health_and_headers(client):
    r = client.get("/api/health")
    assert r.json()["status"] == "ok" and r.headers["x-content-type-options"] == "nosniff"
