
from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from fastapi.responses import Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.activity_log import ActivityLog
from app.models.user import User
from app.schemas.file import FileListResponse, FileResponse
from app.services import auth_service, file_service
from app.middleware.rate_limit import limiter

router = APIRouter(prefix="/files", tags=["Files"])


def _client_ip(request: Request) -> str:
    fwd = request.headers.get("X-Forwarded-For")
    return fwd.split(",")[0].strip() if fwd else (request.client.host if request.client else "unknown")


async def _log(db, user_id, event, ip, detail=None):
    db.add(ActivityLog(user_id=user_id, event_type=event, ip_address=ip, detail=detail))
    await db.flush()


# ── Upload ────────────────────────────────────────────────────────────────────

@router.post("/upload", response_model=FileResponse, status_code=status.HTTP_201_CREATED)
@limiter.limit("20/minute")
async def upload_file(
    request: Request,
    # Encrypted file blob
    file: UploadFile = File(...),
    # Encryption metadata passed as form fields alongside binary
    filename_encrypted: str = Form(...),
    original_name_hint: str = Form(...),
    file_iv: str = Form(...),
    key_salt: str = Form(...),
    mime_type: str = Form(default="application/octet-stream"),
    current_user: User = Depends(auth_service.get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """
    Upload a client-side AES-256-GCM encrypted file.
    The server stores ONLY the encrypted blob + metadata needed for decryption.
    """
    db_file = await file_service.save_encrypted_file(
        db=db,
        user_id=current_user.id,
        file=file,
        filename_encrypted=filename_encrypted,
        original_name_hint=original_name_hint,
        file_iv=file_iv,
        key_salt=key_salt,
        mime_type=mime_type,
    )
    await _log(
        db, current_user.id, "upload", _client_ip(request),
        f"file={db_file.id}, size={db_file.file_size}"
    )
    return db_file


# ── List ──────────────────────────────────────────────────────────────────────

@router.get("/list", response_model=FileListResponse)
async def list_files(
    current_user: User = Depends(auth_service.get_current_user),
    db: AsyncSession = Depends(get_db),
):
    files = await file_service.list_user_files(db, current_user.id)
    return FileListResponse(files=files, total=len(files))


# ── Download (authenticated — owner only) ─────────────────────────────────────

@router.get("/download/{file_id}")
async def download_file(
    file_id: str,
    request: Request,
    current_user: User = Depends(auth_service.get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Download the raw encrypted blob. Client will decrypt it."""
    file = await file_service.get_file_by_id(db, file_id, current_user.id)
    if not file:
        raise HTTPException(status_code=404, detail="File not found")

    data = await file_service.get_file_bytes(file.storage_path)
    await _log(db, current_user.id, "download", _client_ip(request), f"file={file_id}")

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


# ── Delete ────────────────────────────────────────────────────────────────────

@router.delete("/{file_id}", response_model=dict)
async def delete_file(
    file_id: str,
    request: Request,
    current_user: User = Depends(auth_service.get_current_user),
    db: AsyncSession = Depends(get_db),
):
    deleted = await file_service.delete_file(db, file_id, current_user.id)
    if not deleted:
        raise HTTPException(status_code=404, detail="File not found")
    await _log(db, current_user.id, "delete", _client_ip(request), f"file={file_id}")
    return {"success": True, "message": "File deleted"}
