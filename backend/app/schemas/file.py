from __future__ import annotations

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, field_validator


class FileUploadMetadata(BaseModel):
    """Sent alongside encrypted file binary as JSON header."""
    filename_encrypted: str   # AES-GCM encrypted filename, base64
    original_name_hint: str   # e.g. "document.pdf" — shown in UI (not sensitive)
    file_iv: str              # base64 AES-GCM IV used for this file
    key_salt: str             # PBKDF2 salt (same as user's key_salt)
    mime_type: str = "application/octet-stream"

    @field_validator("file_iv")
    @classmethod
    def validate_iv(cls, v: str) -> str:
        if len(v) < 16:
            raise ValueError("file_iv too short")
        return v


class FileResponse(BaseModel):
    id: str
    original_name_hint: str
    filename_encrypted: str
    file_iv: str
    key_salt: str
    mime_type: str
    file_size: int
    uploaded_at: datetime
    is_deleted: bool

    model_config = {"from_attributes": True}


class FileListResponse(BaseModel):
    files: list[FileResponse]
    total: int


class DownloadTokenResponse(BaseModel):
    token: str
    expires_at: datetime
    download_url: str
