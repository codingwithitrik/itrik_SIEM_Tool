from tests.conftest import login


def _login_as(client, email, password):
    token = login(client, email, password).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_role_hierarchy_and_permissions(client, admin_headers):
    # Bootstrapped admin (siem_admin) creates super_admin, admin, operator, viewer
    for name, email, role in [
        ("Super", "super@example.com", "super_admin"),
        ("Admin", "admin2@example.com", "admin"),
        ("Operator", "op@example.com", "operator"),
        ("Viewer", "view@example.com", "viewer"),
    ]:
        res = client.post(
            "/api/v1/users",
            headers=admin_headers,
            json={
                "full_name": name,
                "email": email,
                "password": "StrongPassword123",
                "role": role,
            },
        )
        assert res.status_code == 201

    super_h = _login_as(client, "super@example.com", "StrongPassword123")
    adm_h = _login_as(client, "admin2@example.com", "StrongPassword123")
    op_h = _login_as(client, "op@example.com", "StrongPassword123")
    view_h = _login_as(client, "view@example.com", "StrongPassword123")

    # Viewer cannot create alerts, ingest events, manage rules, or view audit/users
    assert client.post("/api/v1/alerts", headers=view_h, json={"title": "Blocked", "entity": "1.1.1.1"}).status_code == 403
    assert client.post("/api/v1/events", headers=view_h, json={"events": [{"event_type": "x"}]}).status_code == 403
    assert client.get("/api/v1/audit", headers=view_h).status_code == 403
    assert client.get("/api/v1/users", headers=view_h).status_code == 403
    # Viewer CAN create & close tickets
    vt = client.post("/api/v1/tickets", headers=view_h, json={"title": "Viewer ticket"})
    assert vt.status_code == 201
    assert client.patch(f"/api/v1/tickets/{vt.json()['id']}", headers=view_h, json={"status": "closed"}).status_code == 200

    # Operator CAN create alerts & ingest events, CANNOT manage rules or users/audit
    assert client.post("/api/v1/alerts", headers=op_h, json={"title": "Operator alert", "entity": "ws-1"}).status_code == 201
    assert client.get("/api/v1/users", headers=op_h).status_code == 403
    assert client.get("/api/v1/audit", headers=op_h).status_code == 403
    assert client.post(
        "/api/v1/rules",
        headers=op_h,
        json={
            "name": "Op rule",
            "rule_type": "match",
            "event_type": "x",
            "mitre_tactic_id": "TA0006",
            "mitre_technique_id": "T1110",
        },
    ).status_code == 403

    # Admin CAN create operator/viewer & create rules, CANNOT create admin/super_admin or delete rules
    assert client.post(
        "/api/v1/users",
        headers=adm_h,
        json={"full_name": "Op2", "email": "op2@example.com", "password": "StrongPassword123", "role": "operator"},
    ).status_code == 201
    assert client.post(
        "/api/v1/users",
        headers=adm_h,
        json={"full_name": "Bad", "email": "badadm@example.com", "password": "StrongPassword123", "role": "admin"},
    ).status_code == 403

    rule_res = client.post(
        "/api/v1/rules",
        headers=adm_h,
        json={
            "name": "Admin rule",
            "rule_type": "match",
            "event_type": "process_created",
            "mitre_tactic_id": "TA0002",
            "mitre_technique_id": "T1059",
        },
    )
    assert rule_res.status_code == 201
    rule_id = rule_res.json()["id"]
    assert client.delete(f"/api/v1/rules/{rule_id}", headers=adm_h).status_code == 403

    # Super Admin CAN delete rules and create another admin
    assert client.delete(f"/api/v1/rules/{rule_id}", headers=super_h).status_code == 204
    assert client.post(
        "/api/v1/users",
        headers=super_h,
        json={"full_name": "Admin3", "email": "admin3@example.com", "password": "StrongPassword123", "role": "admin"},
    ).status_code == 201

    # Audit logs & stats capture all actions across roles
    logs = client.get("/api/v1/audit", headers=super_h).json()
    assert logs["total"] >= 10
    stats = client.get("/api/v1/audit/stats", headers=super_h).json()
    assert stats["totals"]["total_users"] >= 7
    assert stats["totals"]["total_logs"] >= 10
    assert stats["by_category"]
    assert stats["by_role"]
    assert len(stats["daily_trend"]) == 14
