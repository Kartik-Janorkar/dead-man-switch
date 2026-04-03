from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


class File(Base):
    __tablename__ = "files"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )

    # Encrypted filename (AES-GCM, base64 encoded)
    filename_encrypted: Mapped[str] = mapped_column(String(1024), nullable=False)
    # Original name stored encrypted; display name derived client-side
    original_name_hint: Mapped[str] = mapped_column(String(512), nullable=False)

    # Storage
    storage_path: Mapped[str] = mapped_column(String(1024), nullable=False)

    # Encryption metadata (sent to client for decryption)
    file_iv: Mapped[str] = mapped_column(String(64), nullable=False)   # base64 AES-GCM IV
    key_salt: Mapped[str] = mapped_column(String(64), nullable=False)  # PBKDF2 salt used

    # Stats
    file_size: Mapped[int] = mapped_column(Integer, nullable=False)
    mime_type: Mapped[str] = mapped_column(String(128), default="application/octet-stream")

    # Timestamps
    uploaded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    is_deleted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    def __repr__(self) -> str:
        return f"<File id={self.id} user_id={self.user_id} size={self.file_size}>"


class DownloadToken(Base):
    __tablename__ = "download_tokens"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    token: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    file_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("files.id", ondelete="CASCADE"), nullable=True
    )  # None = all files (transfer token)

    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    def __repr__(self) -> str:
        return f"<DownloadToken id={self.id} used={self.used} expires={self.expires_at}>"
