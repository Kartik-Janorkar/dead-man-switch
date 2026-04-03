"""
Tests for file upload, list, download, and delete endpoints.
"""
from __future__ import annotations

import io
import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport


@pytest.fixture(scope="session")
def anyio_backend():
    return "asyncio"


@pytest_asyncio.fixture(scope="session")
async def auth_client():
    import os, tempfile
    tmp = tempfile.mkdtemp()
    os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///:memory:"
    os.environ["JWT_SECRET_KEY"] = "test-secret-for-files"
    os.environ["SMTP_USERNAME"] = ""
    os.environ["SMTP_PASSWORD"] = ""
    os.environ["UPLOAD_DIR"] = tmp

    from app.main import app
    from app.database import create_tables
    await create_tables()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # Register + login
        await ac.post("/auth/signup", json={
            "email": "fileuser@example.com",
            "password": "FilePass123",
            "key_salt": "b" * 64,
        })
        login = await ac.post("/auth/login", json={
            "email": "fileuser@example.com",
            "password": "FilePass123",
        })
        token = login.json()["access_token"]
        ac.headers.update({"Authorization": f"Bearer {token}"})
        yield ac


FAKE_IV = "dGVzdGl2MTIxMjEy"   # base64 "testiv121212"
FAKE_SALT = "b" * 64


@pytest.mark.anyio
async def test_upload_file(auth_client: AsyncClient):
    encrypted_data = b"\x00\x01\x02" * 100  # Fake encrypted blob
    res = await auth_client.post(
        "/files/upload",
        files={"file": ("encrypted.bin", io.BytesIO(encrypted_data), "application/octet-stream")},
        data={
            "filename_encrypted": "encname==::encblob==",
            "original_name_hint": "test_document.pdf",
            "file_iv": FAKE_IV,
            "key_salt": FAKE_SALT,
            "mime_type": "application/pdf",
        },
    )
    assert res.status_code == 201
    data = res.json()
    assert data["original_name_hint"] == "test_document.pdf"
    assert data["file_iv"] == FAKE_IV
    return data["id"]


@pytest.mark.anyio
async def test_list_files(auth_client: AsyncClient):
    res = await auth_client.get("/files/list")
    assert res.status_code == 200
    data = res.json()
    assert "files" in data
    assert data["total"] >= 1
    assert all("file_iv" in f for f in data["files"])
    assert all("key_salt" in f for f in data["files"])


@pytest.mark.anyio
async def test_upload_empty_file(auth_client: AsyncClient):
    res = await auth_client.post(
        "/files/upload",
        files={"file": ("empty.bin", io.BytesIO(b""), "application/octet-stream")},
        data={
            "filename_encrypted": "test==::test==",
            "original_name_hint": "empty.bin",
            "file_iv": FAKE_IV,
            "key_salt": FAKE_SALT,
        },
    )
    assert res.status_code == 400


@pytest.mark.anyio
async def test_download_encrypted_blob(auth_client: AsyncClient):
    # Get file list first
    list_res = await auth_client.get("/files/list")
    files = list_res.json()["files"]
    if not files:
        pytest.skip("No files to download")
    file_id = files[0]["id"]

    res = await auth_client.get(f"/files/download/{file_id}")
    assert res.status_code == 200
    # Verify IV header present
    assert "x-file-iv" in res.headers or "X-File-IV" in res.headers


@pytest.mark.anyio
async def test_delete_file(auth_client: AsyncClient):
    # Upload a file then delete it
    encrypted_data = b"\xff\xfe" * 50
    upload = await auth_client.post(
        "/files/upload",
        files={"file": ("del.bin", io.BytesIO(encrypted_data), "application/octet-stream")},
        data={
            "filename_encrypted": "del==::del==",
            "original_name_hint": "to_delete.txt",
            "file_iv": FAKE_IV,
            "key_salt": FAKE_SALT,
        },
    )
    file_id = upload.json()["id"]

    del_res = await auth_client.delete(f"/files/{file_id}")
    assert del_res.status_code == 200

    # Verify gone
    list_res = await auth_client.get("/files/list")
    ids = [f["id"] for f in list_res.json()["files"]]
    assert file_id not in ids


@pytest.mark.anyio
async def test_delete_nonexistent_file(auth_client: AsyncClient):
    res = await auth_client.delete("/files/00000000-0000-0000-0000-000000000000")
    assert res.status_code == 404
