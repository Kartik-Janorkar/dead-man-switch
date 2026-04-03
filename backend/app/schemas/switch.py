from __future__ import annotations

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, EmailStr

from app.schemas.auth import MessageResponse


class TrustedContactRequest(BaseModel):
    email: EmailStr


class SwitchStatusResponse(BaseModel):
    status: str
    last_active: datetime
    hours_inactive: float
    warning_sent_at: Optional[datetime]
    transferred_at: Optional[datetime]
    trusted_email: Optional[str]
    file_count: int
    next_action: str        # human-readable next step
    next_action_in_hours: Optional[float]


class ActivityLogEntry(BaseModel):
    event_type: str
    detail: Optional[str]
    timestamp: datetime

    model_config = {"from_attributes": True}


class ActivityLogResponse(BaseModel):
    logs: list[ActivityLogEntry]
    total: int


class TransferTriggerResponse(BaseModel):
    message: str
    token: str
    expires_at: datetime
    success: bool = True
