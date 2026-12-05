import os

# Test settings must be in place before the app is imported.
os.environ["DATABASE_URL"] = "sqlite://"
os.environ["JWT_SECRET"] = "test-secret-test-secret-test-secret-123456"
os.environ["ADMIN_EMAIL"] = "admin@example.com"
os.environ["ADMIN_PASSWORD"] = "TestAdminPass123"
os.environ["INGEST_API_KEY"] = "test-ingest-key"

import pytest
from fastapi.testclient import TestClient

from app.core.database import Base, engine
from app.core.ratelimit import login_limiter
from app.main import app

ADMIN_EMAIL = "admin@example.com"
ADMIN_PASSWORD = "TestAdminPass123"


@pytest.fixture()
def client():
    Base.metadata.drop_all(bind=engine)
    login_limiter.reset()
    with TestClient(app) as test_client:  # runs startup: tables + admin
        yield test_client


def login(client, email=ADMIN_EMAIL, password=ADMIN_PASSWORD):
    return client.post(
        "/api/v1/auth/login", json={"email": email, "password": password}
    )


@pytest.fixture()
def admin_headers(client):
    token = login(client).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
