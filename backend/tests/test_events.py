def _failed_logins(count, ip="203.0.113.9"):
    return {
        "events": [
            {"event_type": "failed_login", "src_ip": ip, "username": "root"}
            for _ in range(count)
        ]
    }


def test_events_require_auth(client):
    assert client.get("/api/v1/events").status_code == 401


def test_brute_force_creates_alert(client, admin_headers):
    response = client.post(
        "/api/v1/events", headers=admin_headers, json=_failed_logins(6)
    )

    assert response.status_code == 201
    assert response.json() == {"accepted": 6, "alerts_created": 1}

    alerts = client.get("/api/v1/alerts", headers=admin_headers).json()
    assert alerts["total"] == 1
    assert alerts["items"][0]["rule_id"] == "brute_force"
    assert alerts["items"][0]["entity"] == "203.0.113.9"


def test_below_threshold_creates_no_alert(client, admin_headers):
    response = client.post(
        "/api/v1/events", headers=admin_headers, json=_failed_logins(3)
    )

    assert response.json()["alerts_created"] == 0


def test_duplicate_alerts_are_suppressed(client, admin_headers):
    client.post("/api/v1/events", headers=admin_headers, json=_failed_logins(6))
    again = client.post("/api/v1/events", headers=admin_headers, json=_failed_logins(6))

    assert again.json()["alerts_created"] == 0


def test_update_alert_status(client, admin_headers):
    client.post("/api/v1/events", headers=admin_headers, json=_failed_logins(6))
    alert = client.get("/api/v1/alerts", headers=admin_headers).json()["items"][0]

    response = client.patch(
        f"/api/v1/alerts/{alert['id']}",
        headers=admin_headers,
        json={"status": "resolved"},
    )

    assert response.status_code == 200
    assert response.json()["status"] == "resolved"


def test_event_search_and_filter(client, admin_headers):
    client.post(
        "/api/v1/events",
        headers=admin_headers,
        json={"events": [
            {"event_type": "login_success", "username": "alice", "severity": "low"},
            {"event_type": "malware_detected", "username": "bob", "severity": "critical"},
        ]},
    )

    by_severity = client.get(
        "/api/v1/events?severity=critical", headers=admin_headers
    ).json()
    assert by_severity["total"] == 1

    by_search = client.get(
        "/api/v1/events?search=alice", headers=admin_headers
    ).json()
    assert by_search["total"] == 1


def test_invalid_ip_rejected(client, admin_headers):
    response = client.post(
        "/api/v1/events",
        headers=admin_headers,
        json={"events": [{"event_type": "x", "src_ip": "not-an-ip"}]},
    )
    assert response.status_code == 422


def test_ingest_with_api_key(client):
    body = {"events": [{"event_type": "login_success", "username": "alice"}]}

    assert client.post("/api/v1/ingest", json=body).status_code == 401
    assert client.post(
        "/api/v1/ingest", json=body, headers={"X-API-Key": "wrong"}
    ).status_code == 401

    ok = client.post(
        "/api/v1/ingest", json=body, headers={"X-API-Key": "test-ingest-key"}
    )
    assert ok.status_code == 201
    assert ok.json()["accepted"] == 1


def test_simulate_and_overview(client, admin_headers):
    simulated = client.post("/api/v1/events/simulate", headers=admin_headers)

    assert simulated.status_code == 201
    # brute force + port scan + privilege escalation + malware
    assert simulated.json()["alerts_created"] == 4

    overview = client.get("/api/v1/stats/overview", headers=admin_headers).json()

    assert overview["totals"]["open_alerts"] == 4
    assert overview["totals"]["critical_open_alerts"] >= 1
    assert len(overview["events_over_time"]) == 24
    assert overview["top_sources"]


def test_manual_alert_creation_and_mitre(client, admin_headers):
    created = client.post(
        "/api/v1/alerts",
        headers=admin_headers,
        json={
            "title": "Suspicious outbound beacon",
            "description": "Detected periodic HTTPS beacon from workstation",
            "severity": "high",
            "entity": "ws-104",
            "event_count": 3,
            "rule_id": "manual",
            "mitre_tactic_id": "TA0011",
            "mitre_technique_id": "T1071.001",
        },
    )
    assert created.status_code == 201
    alert = created.json()
    assert alert["title"] == "Suspicious outbound beacon"
    assert alert["severity"] == "high"
    assert alert["status"] == "open"
    assert alert["entity"] == "ws-104"
    assert alert["event_count"] == 3
    assert alert["mitre_tactic_id"] == "TA0011"
    assert alert["mitre_tactic"] == "Command and Control"
    assert alert["mitre_technique_id"] == "T1071.001"

    bad = client.post(
        "/api/v1/alerts",
        headers=admin_headers,
        json={
            "title": "Mismatch test",
            "entity": "ws-104",
            "mitre_tactic_id": "TA0011",
        },
    )
    assert bad.status_code == 422


def test_auditor_cannot_create_alert(client, admin_headers):
    from tests.conftest import login

    client.post(
        "/api/v1/auth/users",
        headers=admin_headers,
        json={
            "full_name": "Read Only",
            "email": "auditor_alert@example.com",
            "password": "AuditorPassword123",
            "role": "auditor",
        },
    )
    token = login(client, "auditor_alert@example.com", "AuditorPassword123").json()["access_token"]
    auditor_headers = {"Authorization": f"Bearer {token}"}

    res = client.post(
        "/api/v1/alerts",
        headers=auditor_headers,
        json={"title": "Blocked alert", "entity": "10.0.0.1"},
    )
    assert res.status_code == 403


def test_update_and_filter_alert_mitre_mapping(client, admin_headers):
    created = client.post(
        "/api/v1/alerts",
        headers=admin_headers,
        json={"title": "Unmapped suspicious login", "entity": "10.1.2.3"},
    ).json()
    assert created["mitre_technique_id"] is None

    mapped = client.patch(
        f"/api/v1/alerts/{created['id']}",
        headers=admin_headers,
        json={"mitre_tactic_id": "TA0006", "mitre_technique_id": "T1110.003"},
    )
    assert mapped.status_code == 200
    assert mapped.json()["mitre_tactic"] == "Credential Access"
    assert mapped.json()["mitre_technique"] == "Brute Force: Password Spraying"

    filtered = client.get(
        "/api/v1/alerts?mitre_tactic_id=TA0006&mitre_technique_id=T1110.003",
        headers=admin_headers,
    ).json()
    assert filtered["total"] == 1
    assert filtered["items"][0]["id"] == created["id"]

    cleared = client.patch(
        f"/api/v1/alerts/{created['id']}",
        headers=admin_headers,
        json={"mitre_tactic_id": None, "mitre_technique_id": None},
    )
    assert cleared.status_code == 200
    assert cleared.json()["mitre_tactic_id"] is None
    assert cleared.json()["mitre_technique_id"] is None
