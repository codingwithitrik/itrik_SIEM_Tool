def test_ai_status_and_local_features(client, admin_headers):
    status = client.get("/api/v1/ai/status", headers=admin_headers)
    assert status.status_code == 200
    assert status.json()["mode"] == "local-soc"

    alert = client.post(
        "/api/v1/alerts",
        headers=admin_headers,
        json={
            "title": "Mimikatz sekurlsa dump",
            "description": "cmd /c mimikatz sekurlsa::logonpasswords",
            "severity": "critical",
            "entity": "ws-01",
            "event_count": 2,
        },
    ).json()

    triage = client.post(
        "/api/v1/ai/triage-alert",
        headers=admin_headers,
        json={"alert_id": alert["id"]},
    )
    assert triage.status_code == 200
    triage_data = triage.json()
    assert triage_data["risk_score"] >= 80
    assert triage_data["mitre_suggestion"]["technique_id"] == "T1003.001"
    assert triage_data["recommended_actions"]

    ticket = client.post(
        "/api/v1/tickets",
        headers=admin_headers,
        json={"alert_ids": [alert["id"]]},
    ).json()
    summary = client.post(
        "/api/v1/ai/summarize-ticket",
        headers=admin_headers,
        json={"ticket_id": ticket["id"]},
    )
    assert summary.status_code == 200
    assert summary.json()["key"] == ticket["key"]
    assert summary.json()["next_steps"]

    rule_draft = client.post(
        "/api/v1/ai/suggest-rule",
        headers=admin_headers,
        json={"prompt": "Alert when 8 failed ssh logins happen within 60 seconds"},
    )
    assert rule_draft.status_code == 200
    draft = rule_draft.json()["rule"]
    assert draft["rule_type"] == "threshold"
    assert draft["threshold"] == 8
    assert draft["mitre_technique_id"] == "T1110"

    # Confirm the AI-suggested rule is directly accepted by POST /api/v1/rules
    saved_rule = client.post("/api/v1/rules", headers=admin_headers, json=draft)
    assert saved_rule.status_code == 201

    chat = client.post(
        "/api/v1/ai/chat",
        headers=admin_headers,
        json={"message": "What are my MITRE gaps and active alerts?"},
    )
    assert chat.status_code == 200
    assert chat.json()["reply"]
    assert chat.json()["highlights"]
