from __future__ import annotations

import enum
import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, Enum, String, func
from sqlalchemy.dialects.sqlite import TEXT
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class SwitchStatus(str, enum.Enum):
    active = "active"
    warning_sent = "warning_sent"
    transfer_pending = "transfer_pending"
    transferred = "transferred"


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    email: Mapped[str] = mapped_column(String(320), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)

    # Trusted contact
    trusted_email: Mapped[str | None] = mapped_column(String(320), nullable=True)

    # Zero-knowledge: key derivation salt (hex string, PBKDF2)
    key_salt: Mapped[str] = mapped_column(String(64), nullable=False)

    # Inactivity tracking
    last_active: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    switch_status: Mapped[SwitchStatus] = mapped_column(
        Enum(SwitchStatus), default=SwitchStatus.active, nullable=False
    )
    warning_sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    transferred_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # 2FA
    otp_secret: Mapped[str | None] = mapped_column(String(64), nullable=True)
    otp_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    pending_otp: Mapped[str | None] = mapped_column(String(8), nullable=True)
    pending_otp_expires: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # Metadata
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    def __repr__(self) -> str:
        return f"<User id={self.id} email={self.email} status={self.switch_status}>"
