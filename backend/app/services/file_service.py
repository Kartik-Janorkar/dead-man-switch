from __future__ import annotations

import os
import uuid
from pathlib import Path
from typing import Optional

import aiofiles
import aiofiles.os
from fastapi import HTTPException, UploadFile, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.file import File

UPLOAD_DIR = Path(settings.UPLOAD_DIR)


async def ensure_upload_dir(user_id: str) -> Path:
    user_dir = UPLOAD_DIR / user_id
    await aiofiles.os.makedirs(str(user_dir), exist_ok=True)
    return user_dir


# ── Upload ───────────────────────────────────────────────────────────────────

async def save_encrypted_file(
    db: AsyncSession,
    user_id: str,
    file: UploadFile,
    filename_encrypted: str,
    original_name_hint: str,
    file_iv: str,
    key_salt: str,
    mime_type: str,
) -> File:
    """
    Receive an already-encrypted file blob from the client and persist it.
    The server never sees plaintext.
    """
    # Read the file in chunks to avoid memory issues
    chunks: list[bytes] = []
    total_size = 0
    max_bytes = settings.max_file_size_bytes

    while True:
        chunk = await file.read(64 * 1024)  # 64 KB chunks
        if not chunk:
            break
        total_size += len(chunk)
        if total_size > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"File exceeds maximum size of {settings.MAX_FILE_SIZE_MB} MB",
            )
        chunks.append(chunk)

    if total_size == 0:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Empty file")

    # Store in user-specific directory
    user_dir = await ensure_upload_dir(user_id)
    file_id = str(uuid.uuid4())
    storage_path = str(user_dir / file_id)

    async with aiofiles.open(storage_path, "wb") as f:
        for chunk in chunks:
            await f.write(chunk)

    # Persist metadata
    db_file = File(
        id=file_id,
        user_id=user_id,
        filename_encrypted=filename_encrypted,
        original_name_hint=original_name_hint,
        storage_path=storage_path,
        file_iv=file_iv,
        key_salt=key_salt,
        file_size=total_size,
        mime_type=mime_type,
    )
    db.add(db_file)
    await db.flush()
    return db_file


# ── List ─────────────────────────────────────────────────────────────────────

async def list_user_files(db: AsyncSession, user_id: str) -> list[File]:
    result = await db.execute(
        select(File)
        .where(File.user_id == user_id, File.is_deleted == False)
        .order_by(File.uploaded_at.desc())
    )
    return list(result.scalars().all())


# ── Download ─────────────────────────────────────────────────────────────────

async def get_file_by_id(db: AsyncSession, file_id: str, user_id: str) -> Optional[File]:
    result = await db.execute(
        select(File).where(
            File.id == file_id,
            File.user_id == user_id,
            File.is_deleted == False,
        )
    )
    return result.scalar_one_or_none()


async def get_file_bytes(storage_path: str) -> bytes:
    if not os.path.exists(storage_path):
        raise HTTPException(status_code=404, detail="File not found on storage")
    async with aiofiles.open(storage_path, "rb") as f:
        return await f.read()


# ── Delete ───────────────────────────────────────────────────────────────────

async def delete_file(db: AsyncSession, file_id: str, user_id: str) -> bool:
    file = await get_file_by_id(db, file_id, user_id)
    if not file:
        return False

    # Soft-delete in DB
    file.is_deleted = True
    await db.flush()

    # Remove from storage
    try:
        await aiofiles.os.remove(file.storage_path)
    except FileNotFoundError:
        pass  # Already gone

    return True


async def delete_all_user_files(db: AsyncSession, user_id: str) -> int:
    """Delete all files for a user (post-transfer cleanup). Returns count deleted."""
    files = await list_user_files(db, user_id)
    count = 0
    for f in files:
        f.is_deleted = True
        try:
            await aiofiles.os.remove(f.storage_path)
        except FileNotFoundError:
            pass
        count += 1
    return count


# ── File Count ───────────────────────────────────────────────────────────────

async def count_user_files(db: AsyncSession, user_id: str) -> int:
    files = await list_user_files(db, user_id)
    return len(files)
