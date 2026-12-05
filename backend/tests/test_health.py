def test_root(client):
    response = client.get("/")

    assert response.status_code == 200
    assert response.json()["application"] == "SOC Central"


def test_health(client):
    response = client.get("/api/v1/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_database_health(client):
    response = client.get("/api/v1/health/database")

    assert response.status_code == 200
    assert response.json()["database"] == "connected"
