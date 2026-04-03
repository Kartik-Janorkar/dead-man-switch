from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.file import DownloadToken


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


async def create_download_token(
    db: AsyncSession,
    user_id: str,
    file_id: str | None = None,
    expire_hours: int | None = None,
) -> DownloadToken:
    """Create a single-use, time-limited download token."""
    hours = expire_hours or settings.DOWNLOAD_TOKEN_EXPIRE_HOURS
    raw_token = secrets.token_urlsafe(48)

    token = DownloadToken(
        token=raw_token,
        user_id=user_id,
        file_id=file_id,
        expires_at=_now_utc() + timedelta(hours=hours),
    )
    db.add(token)
    await db.flush()
    return token


async def validate_download_token(
    db: AsyncSession, raw_token: str
) -> DownloadToken | None:
    """Validate token — checks expiry and used flag."""
    result = await db.execute(
        select(DownloadToken).where(DownloadToken.token == raw_token)
    )
    token = result.scalar_one_or_none()
    if not token:
        return None
    if token.used:
        return None
    if _now_utc() > token.expires_at.replace(tzinfo=timezone.utc):
        return None
    return token


async def mark_token_used(db: AsyncSession, token: DownloadToken) -> None:
    token.used = True
    await db.flush()
