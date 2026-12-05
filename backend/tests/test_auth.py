from tests.conftest import ADMIN_EMAIL, login


def test_login_success(client):
    response = login(client)

    assert response.status_code == 200
    assert response.json()["access_token"]


def test_login_is_case_insensitive_on_email(client):
    assert login(client, email="ADMIN@Example.com").status_code == 200


def test_login_wrong_password(client):
    assert login(client, password="wrong-password").status_code == 401


def test_me_requires_token(client):
    assert client.get("/api/v1/auth/me").status_code == 401


def test_me_returns_profile(client, admin_headers):
    response = client.get("/api/v1/auth/me", headers=admin_headers)

    assert response.status_code == 200
    assert response.json()["email"] == ADMIN_EMAIL
    assert response.json()["role"] == "siem_admin"


def test_login_rate_limit(client):
    for _ in range(5):
        assert login(client, password="bad-password").status_code == 401

    assert login(client, password="bad-password").status_code == 429


def test_admin_can_create_user_and_auditor_is_read_only(client, admin_headers):
    created = client.post(
        "/api/v1/auth/users",
        headers=admin_headers,
        json={
            "full_name": "Audit Person",
            "email": "auditor@example.com",
            "password": "AuditorPassword123",
            "role": "auditor",
        },
    )
    assert created.status_code == 201

    token = login(client, "auditor@example.com", "AuditorPassword123").json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # An auditor can read but not write.
    assert client.get("/api/v1/events", headers=headers).status_code == 200
    blocked = client.post(
        "/api/v1/events",
        headers=headers,
        json={"events": [{"event_type": "login_success"}]},
    )
    assert blocked.status_code == 403


def test_invalid_role_rejected(client, admin_headers):
    response = client.post(
        "/api/v1/auth/users",
        headers=admin_headers,
        json={
            "full_name": "Someone",
            "email": "someone@example.com",
            "password": "SomePassword12345",
            "role": "god_mode",
        },
    )
    assert response.status_code == 422
