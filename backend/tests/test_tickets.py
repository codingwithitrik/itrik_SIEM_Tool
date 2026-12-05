import uuid

from tests.conftest import login


def _make_alert(client, headers):
    client.post("/api/v1/events", headers=headers, json={"events": [
        {"event_type": "failed_login", "src_ip": "203.0.113.9", "username": "root"} for _ in range(6)
    ]})
    return client.get("/api/v1/alerts", headers=headers).json()["items"][0]


def _user_headers(client, admin_headers, role):
    email = f"{role}@example.com"
    created = client.post("/api/v1/auth/users", headers=admin_headers, json={
        "full_name": f"{role} person", "email": email,
        "password": "AnalystPassword123", "role": role,
    })
    token = login(client, email, "AnalystPassword123").json()["access_token"]
    return {"Authorization": f"Bearer {token}"}, created.json()["id"]


def test_create_ticket_from_alert(client, admin_headers):
    alert = _make_alert(client, admin_headers)

    response = client.post("/api/v1/tickets", headers=admin_headers, json={"alert_ids": [alert["id"]]})
    assert response.status_code == 201
    ticket = response.json()

    assert ticket["key"] == "SOC-0001"
    assert ticket["status"] == "open"
    assert ticket["severity"] == alert["severity"]
    assert "203.0.113.9" in ticket["title"]
    assert ticket["alert_count"] == 1
    assert ticket["alerts"][0]["mitre_technique_id"] == "T1110"
    assert "T1110" in ticket["description"]
    assert any(c["kind"] == "system" and c["body"] == "Ticket created" for c in ticket["comments"])

    # The alert moves to "investigating" when someone starts working on it.
    after = client.get("/api/v1/alerts", headers=admin_headers).json()["items"][0]
    assert after["status"] == "investigating"


def test_manual_ticket_needs_title_or_alert(client, admin_headers):
    assert client.post("/api/v1/tickets", headers=admin_headers, json={}).status_code == 422

    ok = client.post("/api/v1/tickets", headers=admin_headers,
                     json={"title": "Review VPN access", "severity": "low"})
    assert ok.status_code == 201
    assert ok.json()["alert_count"] == 0

    second = client.post("/api/v1/tickets", headers=admin_headers, json={"title": "Another one"})
    assert second.json()["key"] == "SOC-0002"


def test_unknown_alert_rejected(client, admin_headers):
    response = client.post("/api/v1/tickets", headers=admin_headers,
                           json={"alert_ids": [str(uuid.uuid4())]})
    assert response.status_code == 404


def test_status_workflow_logs_activity_and_sets_resolved_at(client, admin_headers):
    ticket = client.post("/api/v1/tickets", headers=admin_headers,
                         json={"title": "Phishing report", "severity": "high"}).json()
    url = f"/api/v1/tickets/{ticket['id']}"

    working = client.patch(url, headers=admin_headers, json={"status": "in_progress"}).json()
    assert working["status"] == "in_progress"
    assert working["resolved_at"] is None

    done = client.patch(url, headers=admin_headers, json={"status": "resolved"}).json()
    assert done["resolved_at"] is not None
    assert any("in progress to resolved" in c["body"] for c in done["comments"])

    reopened = client.patch(url, headers=admin_headers, json={"status": "open"}).json()
    assert reopened["resolved_at"] is None


def test_severity_change_recalculates_due_date(client, admin_headers):
    ticket = client.post("/api/v1/tickets", headers=admin_headers,
                         json={"title": "Odd traffic", "severity": "low"}).json()
    changed = client.patch(f"/api/v1/tickets/{ticket['id']}", headers=admin_headers,
                           json={"severity": "critical"}).json()

    assert changed["severity"] == "critical"
    assert changed["due_at"] < ticket["due_at"]


def test_assignment_and_validation(client, admin_headers):
    _, l2_id = _user_headers(client, admin_headers, "soc_l2")
    _, auditor_id = _user_headers(client, admin_headers, "auditor")
    ticket = client.post("/api/v1/tickets", headers=admin_headers, json={"title": "Check host"}).json()
    url = f"/api/v1/tickets/{ticket['id']}"

    assigned = client.patch(url, headers=admin_headers, json={"assignee_id": l2_id}).json()
    assert assigned["assignee_name"] == "soc_l2 person"

    # Unknown ids cannot own a ticket; any active user (including auditor) can.
    assigned_auditor = client.patch(url, headers=admin_headers, json={"assignee_id": auditor_id})
    assert assigned_auditor.status_code == 200
    assert assigned_auditor.json()["assignee_name"] == "auditor person"

    assert client.patch(url, headers=admin_headers,
                        json={"assignee_id": str(uuid.uuid4())}).status_code == 422

    unassigned = client.patch(url, headers=admin_headers, json={"assignee_id": None}).json()
    assert unassigned["assignee_id"] is None

    names = [a["full_name"] for a in client.get("/api/v1/tickets/assignees", headers=admin_headers).json()]
    assert "soc_l2 person" in names and "auditor person" in names


def test_any_user_can_create_edit_comment_and_close_tickets(client, admin_headers):
    auditor, _ = _user_headers(client, admin_headers, "auditor")
    created = client.post("/api/v1/tickets", headers=auditor, json={"title": "User raised ticket", "severity": "medium"})
    assert created.status_code == 201
    url = f"/api/v1/tickets/{created.json()['id']}"

    assert client.get("/api/v1/tickets", headers=auditor).status_code == 200
    assert client.get(url, headers=auditor).status_code == 200
    edited = client.patch(url, headers=auditor, json={"title": "Edited by user", "severity": "high"})
    assert edited.status_code == 200
    assert edited.json()["title"] == "Edited by user"

    closed = client.patch(url, headers=auditor, json={"status": "closed"})
    assert closed.status_code == 200
    assert closed.json()["status"] == "closed"
    assert closed.json()["resolved_at"] is not None

    assert client.post(f"{url}/comments", headers=auditor, json={"body": "Closed after check"}).status_code == 201
    assert client.get("/api/v1/tickets").status_code == 401
    assert client.post("/api/v1/tickets", json={"title": "Anon blocked"}).status_code == 401


def test_comments(client, admin_headers):
    ticket = client.post("/api/v1/tickets", headers=admin_headers, json={"title": "Discuss me"}).json()
    url = f"/api/v1/tickets/{ticket['id']}"

    posted = client.post(f"{url}/comments", headers=admin_headers, json={"body": "Checked the logs."})
    assert posted.status_code == 201
    assert posted.json()["author_name"] == "SOC Administrator"

    assert client.post(f"{url}/comments", headers=admin_headers, json={"body": ""}).status_code == 422

    detail = client.get(url, headers=admin_headers).json()
    assert [c["kind"] for c in detail["comments"]] == ["system", "comment"]


def test_link_and_unlink_alert(client, admin_headers):
    alert = _make_alert(client, admin_headers)
    ticket = client.post("/api/v1/tickets", headers=admin_headers, json={"title": "Investigate"}).json()
    url = f"/api/v1/tickets/{ticket['id']}"

    linked = client.post(f"{url}/alerts", headers=admin_headers, json={"alert_id": alert["id"]})
    assert linked.status_code == 200
    assert linked.json()["alert_count"] == 1

    again = client.post(f"{url}/alerts", headers=admin_headers, json={"alert_id": alert["id"]})
    assert again.status_code == 409

    unlinked = client.delete(f"{url}/alerts/{alert['id']}", headers=admin_headers)
    assert unlinked.status_code == 200
    assert unlinked.json()["alert_count"] == 0
    assert client.delete(f"{url}/alerts/{alert['id']}", headers=admin_headers).status_code == 404


def test_list_filters_and_overview_counts(client, admin_headers):
    open_ticket = client.post("/api/v1/tickets", headers=admin_headers,
                              json={"title": "Still open", "severity": "high"}).json()
    done = client.post("/api/v1/tickets", headers=admin_headers,
                       json={"title": "All finished", "severity": "low"}).json()
    client.patch(f"/api/v1/tickets/{done['id']}", headers=admin_headers, json={"status": "closed"})

    everything = client.get("/api/v1/tickets", headers=admin_headers).json()
    assert everything["total"] == 2
    assert everything["items"][0]["number"] == 2  # newest first

    open_only = client.get("/api/v1/tickets?open_only=true", headers=admin_headers).json()
    assert [t["id"] for t in open_only["items"]] == [open_ticket["id"]]

    assert client.get("/api/v1/tickets?severity=low", headers=admin_headers).json()["total"] == 1
    assert client.get("/api/v1/tickets?search=finished", headers=admin_headers).json()["total"] == 1
    assert client.get("/api/v1/tickets?mine=true", headers=admin_headers).json()["total"] == 0

    totals = client.get("/api/v1/stats/overview", headers=admin_headers).json()["totals"]
    assert totals["open_tickets"] == 1
    assert totals["overdue_tickets"] == 0

    stats = client.get("/api/v1/tickets/stats", headers=admin_headers).json()
    assert stats["totals"]["total"] == 2
    assert stats["totals"]["active"] == 1
    assert stats["totals"]["closed"] == 1
    by_status = {s["status"]: s["count"] for s in stats["by_status"]}
    assert by_status["open"] == 1 and by_status["closed"] == 1
    by_sev = {s["severity"]: s["count"] for s in stats["by_severity"]}
    assert by_sev["high"] == 1 and by_sev["low"] == 1
    assert len(stats["daily_trend"]) == 14
    assert stats["daily_trend"][-1]["created"] == 2
    assert stats["daily_trend"][-1]["closed"] == 1
