from tests.conftest import login


def _rule(**overrides):
    body = {
        "name": "Mimikatz command line",
        "description": "Credential dumping tool on the command line",
        "rule_type": "match",
        "event_type": "process_created",
        "message_contains": "sekurlsa",
        "severity": "critical",
        "mitre_tactic_id": "TA0006",
        "mitre_technique_id": "T1003.001",
    }
    body.update(overrides)
    return body


def _analyst_headers(client, admin_headers, role="soc_l3"):
    email = f"{role}@example.com"
    client.post(
        "/api/v1/auth/users", headers=admin_headers,
        json={"full_name": "Some Analyst", "email": email,
              "password": "AnalystPassword123", "role": role},
    )
    token = login(client, email, "AnalystPassword123").json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_builtin_rules_are_seeded_with_mitre(client, admin_headers):
    data = client.get("/api/v1/rules", headers=admin_headers).json()
    by_key = {r["rule_key"]: r for r in data["items"]}

    assert {"brute_force", "port_scan", "priv_escalation", "malware_detected",
            "audit_policy_changed", "scheduled_task_created"} <= by_key.keys()
    assert by_key["brute_force"]["mitre_technique_id"] == "T1110"
    assert by_key["brute_force"]["mitre_tactic"] == "Credential Access"
    assert by_key["audit_policy_changed"]["mitre_technique_id"] == "T1562.002"
    assert all(r["builtin"] for r in data["items"])


def test_only_admin_can_create_update_delete_rules(client, admin_headers):
    for role in ("soc_manager", "soc_l3", "soc_l1", "auditor"):
        headers = _analyst_headers(client, admin_headers, role)

        assert client.post("/api/v1/rules", headers=headers, json=_rule()).status_code == 403
        assert client.get("/api/v1/rules", headers=headers).status_code == 200  # read is fine

        rule_id = client.get("/api/v1/rules", headers=headers).json()["items"][0]["id"]
        assert client.patch(f"/api/v1/rules/{rule_id}", headers=headers,
                            json={"enabled": False}).status_code == 403
        assert client.delete(f"/api/v1/rules/{rule_id}", headers=headers).status_code == 403

    assert client.post("/api/v1/rules", json=_rule()).status_code == 401


def test_admin_creates_rule_and_it_raises_mapped_alert(client, admin_headers):
    created = client.post("/api/v1/rules", headers=admin_headers, json=_rule())
    assert created.status_code == 201
    rule = created.json()
    assert rule["builtin"] is False
    assert rule["mitre_technique"].startswith("OS Credential Dumping")

    client.post("/api/v1/events", headers=admin_headers, json={"events": [
        {"event_type": "process_created", "host": "ws-01", "message": "cmd /c mimikatz sekurlsa::logonpasswords"},
        {"event_type": "process_created", "host": "ws-02", "message": "notepad.exe"},
    ]})

    alerts = client.get("/api/v1/alerts", headers=admin_headers).json()["items"]
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == rule["rule_key"]
    assert alerts[0]["severity"] == "critical"
    assert alerts[0]["entity"] == "ws-01"
    assert alerts[0]["mitre_tactic_id"] == "TA0006"
    assert alerts[0]["mitre_technique_id"] == "T1003.001"


def test_threshold_rule_with_critical_escalation(client, admin_headers):
    client.post("/api/v1/rules", headers=admin_headers, json=_rule(
        name="Many 403s", rule_type="threshold", event_type="web_forbidden",
        message_contains=None, group_by="src_ip", threshold=3, window_seconds=60,
        critical_at=6, severity="medium",
        mitre_tactic_id="TA0043", mitre_technique_id="T1595.002",
    ))
    events = [{"event_type": "web_forbidden", "src_ip": "203.0.113.7"} for _ in range(7)]
    client.post("/api/v1/events", headers=admin_headers, json={"events": events})

    alert = client.get("/api/v1/alerts", headers=admin_headers).json()["items"][0]
    assert alert["severity"] == "critical"
    assert alert["event_count"] == 7
    assert alert["mitre_tactic"] == "Reconnaissance"


def test_disabled_rule_does_not_fire(client, admin_headers):
    rule_id = client.post("/api/v1/rules", headers=admin_headers, json=_rule()).json()["id"]
    client.patch(f"/api/v1/rules/{rule_id}", headers=admin_headers, json={"enabled": False})

    client.post("/api/v1/events", headers=admin_headers, json={"events": [
        {"event_type": "process_created", "host": "ws-01", "message": "sekurlsa"},
    ]})
    assert client.get("/api/v1/alerts", headers=admin_headers).json()["total"] == 0


def test_mitre_validation(client, admin_headers):
    bad_tactic = client.post("/api/v1/rules", headers=admin_headers,
                             json=_rule(mitre_tactic_id="TA9999"))
    assert bad_tactic.status_code == 422

    bad_format = client.post("/api/v1/rules", headers=admin_headers,
                             json=_rule(mitre_technique_id="1003"))
    assert bad_format.status_code == 422

    # T1110 is Credential Access, not Impact.
    mismatch = client.post("/api/v1/rules", headers=admin_headers,
                           json=_rule(mitre_tactic_id="TA0040", mitre_technique_id="T1110"))
    assert mismatch.status_code == 422

    # Unknown but well-formed technique needs a name.
    no_name = client.post("/api/v1/rules", headers=admin_headers,
                          json=_rule(mitre_technique_id="T1649"))
    assert no_name.status_code == 422
    named = client.post("/api/v1/rules", headers=admin_headers,
                        json=_rule(mitre_technique_id="T1649",
                                   mitre_technique_name="Steal or Forge Authentication Certificates"))
    assert named.status_code == 201


def test_rule_shape_validation(client, admin_headers):
    no_filter = client.post("/api/v1/rules", headers=admin_headers,
                            json=_rule(event_type=None, message_contains=None))
    assert no_filter.status_code == 422

    low_threshold = client.post("/api/v1/rules", headers=admin_headers,
                                json=_rule(rule_type="threshold", threshold=1))
    assert low_threshold.status_code == 422

    no_distinct = client.post("/api/v1/rules", headers=admin_headers,
                              json=_rule(rule_type="distinct_count", threshold=5))
    assert no_distinct.status_code == 422


def test_builtin_cannot_be_deleted_custom_can(client, admin_headers):
    items = client.get("/api/v1/rules", headers=admin_headers).json()["items"]
    builtin_id = next(r["id"] for r in items if r["rule_key"] == "brute_force")
    assert client.delete(f"/api/v1/rules/{builtin_id}", headers=admin_headers).status_code == 400

    custom_id = client.post("/api/v1/rules", headers=admin_headers, json=_rule()).json()["id"]
    assert client.delete(f"/api/v1/rules/{custom_id}", headers=admin_headers).status_code == 204
    assert client.delete(f"/api/v1/rules/{custom_id}", headers=admin_headers).status_code == 404


def test_duplicate_key_and_update_mitre(client, admin_headers):
    first = client.post("/api/v1/rules", headers=admin_headers, json=_rule(rule_key="my-rule"))
    assert first.status_code == 201
    dup = client.post("/api/v1/rules", headers=admin_headers, json=_rule(rule_key="my-rule"))
    assert dup.status_code == 409

    updated = client.patch(f"/api/v1/rules/{first.json()['id']}", headers=admin_headers,
                           json={"mitre_tactic_id": "TA0006", "mitre_technique_id": "T1003.003"})
    assert updated.status_code == 200
    assert updated.json()["mitre_technique"].startswith("OS Credential Dumping: NTDS")


def test_windows_audit_policy_rule_fires_with_mitre(client, admin_headers):
    client.post("/api/v1/events", headers=admin_headers, json={"events": [
        {"event_type": "audit_policy_changed", "host": "dc01", "severity": "high",
         "message": "System audit policy was changed."},
    ]})
    alert = client.get("/api/v1/alerts", headers=admin_headers).json()["items"][0]
    assert alert["rule_id"] == "audit_policy_changed"
    assert alert["mitre_tactic_id"] == "TA0005"
    assert alert["mitre_technique_id"] == "T1562.002"


def test_mitre_catalog_and_overview(client, admin_headers):
    catalog = client.get("/api/v1/rules/mitre", headers=admin_headers).json()
    assert len(catalog["tactics"]) == 14
    assert any(t["id"] == "T1110" for t in catalog["techniques"])

    client.post("/api/v1/events/simulate", headers=admin_headers)
    overview = client.get("/api/v1/stats/mitre", headers=admin_headers).json()
    tactics = {t["tactic_id"]: t for t in overview["tactics"]}

    assert len(overview["tactics"]) == 14
    assert tactics["TA0006"]["alerts"] >= 1 and tactics["TA0006"]["rules"] >= 1
    assert overview["top_techniques"]

    matrix = client.get("/api/v1/stats/mitre/matrix", headers=admin_headers).json()
    assert len(matrix["tactics"]) == 14
    cred = next(t for t in matrix["tactics"] if t["tactic_id"] == "TA0006")
    t1110 = next(te for te in cred["techniques"] if te["technique_id"] == "T1110")
    assert t1110["rules"] >= 1
    assert t1110["alerts"] >= 1
