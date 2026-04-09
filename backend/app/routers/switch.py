
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, BackgroundTasks, status
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import get_db
from app.models.activity_log import ActivityLog
from app.models.file import DownloadToken, File
from app.models.user import SwitchStatus, User
from app.schemas.switch import (
    ActivityLogResponse,
    SwitchStatusResponse,
    TransferTriggerResponse,
    TrustedContactRequest,
)
from app.schemas.auth import MessageResponse
from app.services import auth_service, crypto_service, email_service, file_service
from app.middleware.rate_limit import limiter

router = APIRouter(prefix="/switch", tags=["Automated Secure Vault"])


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _client_ip(request: Request) -> str:
    fwd = request.headers.get("X-Forwarded-For")
    return fwd.split(",")[0].strip() if fwd else (request.client.host if request.client else "unknown")


async def _log(db, user_id, event, ip=None, detail=None):
    db.add(ActivityLog(user_id=user_id, event_type=event, ip_address=ip, detail=detail))
    await db.flush()


# ── Status ────────────────────────────────────────────────────────────────────

@router.get("/status", response_model=SwitchStatusResponse)
async def get_status(
    current_user: User = Depends(auth_service.get_current_user),
    db: AsyncSession = Depends(get_db),
):
    last_active = current_user.last_active
    if last_active.tzinfo is None:
        last_active = last_active.replace(tzinfo=timezone.utc)

    hours_inactive = (_now_utc() - last_active).total_seconds() / 3600
    file_count = await file_service.count_user_files(db, current_user.id)

    # Compute next action info
    if current_user.switch_status == SwitchStatus.active:
        remaining_h = max(0, settings.WARNING_AFTER_HOURS - hours_inactive)
        next_action = f"Warning email in {remaining_h:.1f} hours of inactivity"
        next_action_in_hours = remaining_h
    elif current_user.switch_status == SwitchStatus.warning_sent:
        remaining_h = max(0, settings.TRANSFER_AFTER_HOURS - hours_inactive)
        next_action = f"File transfer in {remaining_h:.1f} hours if still inactive"
        next_action_in_hours = remaining_h
    elif current_user.switch_status == SwitchStatus.transferred:
        next_action = "Files have been sent to your trusted contact"
        next_action_in_hours = None
    else:
        next_action = "Transfer pending — add a trusted contact"
        next_action_in_hours = None

    return SwitchStatusResponse(
        status=current_user.switch_status.value,
        last_active=last_active,
        hours_inactive=round(hours_inactive, 2),
        warning_sent_at=current_user.warning_sent_at,
        transferred_at=current_user.transferred_at,
        trusted_email=current_user.trusted_email,
        file_count=file_count,
        next_action=next_action,
        next_action_in_hours=round(next_action_in_hours, 2) if next_action_in_hours else None,
    )


# ── Check-in (I'm Alive) ──────────────────────────────────────────────────────

@router.post("/checkin", response_model=MessageResponse)
async def checkin(
    request: Request,
    current_user: User = Depends(auth_service.get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Reset the inactivity timer manually."""
    current_user.last_active = _now_utc()
    if current_user.switch_status in (SwitchStatus.warning_sent, SwitchStatus.transfer_pending):
        current_user.switch_status = SwitchStatus.active
        current_user.warning_sent_at = None
    await db.flush()
    await _log(db, current_user.id, "checkin", _client_ip(request))
    return MessageResponse(message="Check-in recorded. Timer reset.")


# ── Trusted Contact ───────────────────────────────────────────────────────────

@router.put("/trusted", response_model=MessageResponse)
@limiter.limit("10/minute")
async def set_trusted_contact(
    request: Request,
    body: TrustedContactRequest,
    current_user: User = Depends(auth_service.get_current_user),
    db: AsyncSession = Depends(get_db),
):
    if body.email.lower() == current_user.email.lower():
        raise HTTPException(status_code=400, detail="Trusted contact cannot be yourself")

    current_user.trusted_email = body.email.lower()
    await db.flush()
    await _log(db, current_user.id, "trusted_added", _client_ip(request), body.email)
    return MessageResponse(message=f"Trusted contact set to {body.email}")


@router.delete("/trusted", response_model=MessageResponse)
async def remove_trusted_contact(
    request: Request,
    current_user: User = Depends(auth_service.get_current_user),
    db: AsyncSession = Depends(get_db),
):
    current_user.trusted_email = None
    await db.flush()
    await _log(db, current_user.id, "trusted_removed", _client_ip(request))
    return MessageResponse(message="Trusted contact removed")


# ── Emergency Manual Transfer ─────────────────────────────────────────────────

@router.post("/trigger", response_model=TransferTriggerResponse)
@limiter.limit("3/hour")
async def manual_trigger(
    request: Request,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(auth_service.get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Emergency: immediately send files to trusted contact."""
    if not current_user.trusted_email:
        raise HTTPException(status_code=400, detail="No trusted contact configured")

    file_count = await file_service.count_user_files(db, current_user.id)
    if file_count == 0:
        raise HTTPException(status_code=400, detail="No files to transfer")

    token_obj = await crypto_service.create_download_token(db, current_user.id, file_id=None)
    download_url = (
        f"{settings.FRONTEND_URL}/transfer.html"
        f"?token={token_obj.token}&salt={current_user.key_salt}"
    )

    background_tasks.add_task(
        email_service.send_transfer_email,
        to=current_user.trusted_email,
        owner_email=current_user.email,
        file_count=file_count,
        download_url=download_url,
        expires_hours=settings.DOWNLOAD_TOKEN_EXPIRE_HOURS,
        key_salt=current_user.key_salt,
    )

    current_user.switch_status = SwitchStatus.transferred
    current_user.transferred_at = _now_utc()
    await db.flush()
    await _log(db, current_user.id, "manual_transfer", _client_ip(request))

    return TransferTriggerResponse(
        message=f"Transfer initiated to {current_user.trusted_email}",
        token=token_obj.token,
        expires_at=token_obj.expires_at,
    )


# ── Public: Trusted Contact Download (via token) ──────────────────────────────

@router.get("/download/{token}")
async def trusted_download(
    token: str,
    db: AsyncSession = Depends(get_db),
):
    """Public endpoint — trusted contact uses this with their one-time token."""
    token_obj = await crypto_service.validate_download_token(db, token)
    if not token_obj:
        raise HTTPException(status_code=404, detail="Token not found, expired, or already used")

    # Get all files for owner
    files = await file_service.list_user_files(db, token_obj.user_id)
    if not files:
        raise HTTPException(status_code=404, detail="No files found")

    # Return file metadata list (JSON) — client fetches individual files separately
    file_list = [
        {
            "id": f.id,
            "original_name_hint": f.original_name_hint,
            "filename_encrypted": f.filename_encrypted,
            "file_iv": f.file_iv,
            "key_salt": f.key_salt,
            "mime_type": f.mime_type,
            "file_size": f.file_size,
            "uploaded_at": f.uploaded_at.isoformat(),
        }
        for f in files
    ]

    from fastapi.responses import JSONResponse
    return JSONResponse({"files": file_list, "token": token})


@router.get("/download/{token}/file/{file_id}")
async def trusted_download_file(
    token: str,
    file_id: str,
    db: AsyncSession = Depends(get_db),
):
    """Download a single encrypted file using a valid transfer token."""
    token_obj = await crypto_service.validate_download_token(db, token)
    if not token_obj:
        raise HTTPException(status_code=404, detail="Invalid or expired token")

    # Look up the file (no user ownership check — token grants access)
    result = await db.execute(
        select(File).where(File.id == file_id, File.user_id == token_obj.user_id, File.is_deleted == False)
    )
    file = result.scalar_one_or_none()
    if not file:
        raise HTTPException(status_code=404, detail="File not found")

    data = await file_service.get_file_bytes(file.storage_path)

    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="encrypted_{file_id}.bin"',
            "X-File-IV": file.file_iv,
            "X-Key-Salt": file.key_salt,
            "X-Filename-Encrypted": file.filename_encrypted,
        },
    )


# ── Activity Log ──────────────────────────────────────────────────────────────

@router.get("/activity", response_model=ActivityLogResponse)
async def get_activity(
    limit: int = 50,
    current_user: User = Depends(auth_service.get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(ActivityLog)
        .where(ActivityLog.user_id == current_user.id)
        .order_by(ActivityLog.timestamp.desc())
        .limit(min(limit, 100))
    )
    logs = list(result.scalars().all())
    return ActivityLogResponse(logs=logs, total=len(logs))
