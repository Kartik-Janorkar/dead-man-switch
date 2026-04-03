"""
Tests for authentication endpoints.
"""
from __future__ import annotations

import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport


@pytest.fixture(scope="session")
def anyio_backend():
    return "asyncio"


@pytest_asyncio.fixture(scope="session")
async def client():
    """Create test client with in-memory SQLite DB."""
    import os
    os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///:memory:"
    os.environ["JWT_SECRET_KEY"] = "test-secret-key-for-testing-only"
    os.environ["SMTP_USERNAME"] = ""  # Disable email sending
    os.environ["SMTP_PASSWORD"] = ""

    from app.main import app
    from app.database import create_tables
    await create_tables()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac


TEST_EMAIL = "test@example.com"
TEST_PASSWORD = "TestPass123"
TEST_SALT = "a" * 64  # 64 hex chars = 32 bytes


@pytest.mark.anyio
async def test_signup(client: AsyncClient):
    res = await client.post("/auth/signup", json={
        "email": TEST_EMAIL,
        "password": TEST_PASSWORD,
        "key_salt": TEST_SALT,
    })
    assert res.status_code == 201
    data = res.json()
    assert data["success"] is True


@pytest.mark.anyio
async def test_signup_duplicate(client: AsyncClient):
    res = await client.post("/auth/signup", json={
        "email": TEST_EMAIL,
        "password": TEST_PASSWORD,
        "key_salt": TEST_SALT,
    })
    assert res.status_code == 409


@pytest.mark.anyio
async def test_signup_weak_password(client: AsyncClient):
    res = await client.post("/auth/signup", json={
        "email": "weak@example.com",
        "password": "short",
        "key_salt": TEST_SALT,
    })
    assert res.status_code == 422


@pytest.mark.anyio
async def test_login(client: AsyncClient):
    res = await client.post("/auth/login", json={
        "email": TEST_EMAIL,
        "password": TEST_PASSWORD,
    })
    assert res.status_code == 200
    data = res.json()
    assert "access_token" in data
    assert "refresh_token" in data
    assert data["token_type"] == "bearer"


@pytest.mark.anyio
async def test_login_wrong_password(client: AsyncClient):
    res = await client.post("/auth/login", json={
        "email": TEST_EMAIL,
        "password": "WrongPass999",
    })
    assert res.status_code == 401


@pytest.mark.anyio
async def test_get_me(client: AsyncClient):
    # Login first
    login = await client.post("/auth/login", json={
        "email": TEST_EMAIL,
        "password": TEST_PASSWORD,
    })
    token = login.json()["access_token"]

    res = await client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200
    data = res.json()
    assert data["email"] == TEST_EMAIL


@pytest.mark.anyio
async def test_refresh_token(client: AsyncClient):
    login = await client.post("/auth/login", json={
        "email": TEST_EMAIL,
        "password": TEST_PASSWORD,
    })
    refresh_token = login.json()["refresh_token"]

    res = await client.post("/auth/refresh", json={"refresh_token": refresh_token})
    assert res.status_code == 200
    assert "access_token" in res.json()


@pytest.mark.anyio
async def test_unauthorized_without_token(client: AsyncClient):
    res = await client.get("/auth/me")
    assert res.status_code == 401


@pytest.mark.anyio
async def test_health(client: AsyncClient):
    res = await client.get("/health")
    assert res.status_code == 200
    assert res.json()["status"] == "healthy"
