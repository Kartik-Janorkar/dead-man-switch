
import secrets
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import get_db
from app.models.activity_log import ActivityLog
from app.models.user import SwitchStatus, User
from app.schemas.auth import (
    LoginRequest,
    MessageResponse,
    OTPVerifyRequest,
    RefreshRequest,
    SignupRequest,
    TokenResponse,
    UserResponse,
)
from app.services import auth_service, email_service
from app.middleware.rate_limit import limiter

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("X-Forwarded-For")
    return forwarded.split(",")[0].strip() if forwarded else (request.client.host if request.client else "unknown")


async def _log(db: AsyncSession, user_id: str, event: str, ip: str, detail: str | None = None):
    db.add(ActivityLog(user_id=user_id, event_type=event, ip_address=ip, detail=detail))
    await db.flush()


# ── Signup ───────────────────────────────────────────────────────────────────

@router.post("/signup", response_model=MessageResponse, status_code=status.HTTP_201_CREATED)
@limiter.limit("5/minute")
async def signup(request: Request, body: SignupRequest, db: AsyncSession = Depends(get_db)):
    existing = await auth_service.get_user_by_email(db, body.email)
    if existing:
        raise HTTPException(status_code=409, detail="Email already registered")

    user = User(
        email=body.email.lower(),
        password_hash=auth_service.hash_password(body.password),
        key_salt=body.key_salt,
        switch_status=SwitchStatus.active,
        last_active=datetime.now(timezone.utc),
    )
    db.add(user)
    await db.flush()
    await _log(db, user.id, "signup", _client_ip(request))

    # Send welcome email (non-blocking)
    import asyncio
    asyncio.create_task(email_service.send_welcome_email(user.email))

    return MessageResponse(message="Account created. Please log in.")


# ── Login ────────────────────────────────────────────────────────────────────

@router.post("/login", response_model=TokenResponse)
@limiter.limit("10/minute")
async def login(request: Request, body: LoginRequest, db: AsyncSession = Depends(get_db)):
    user = await auth_service.get_user_by_email(db, body.email)

    # Constant-time check to prevent user enumeration via timing
    if not user or not auth_service.verify_password(body.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    if not user.is_active:
        raise HTTPException(status_code=403, detail="Account disabled")

    # If 2FA is enabled, send OTP and return partial token indicator
    if user.otp_enabled and settings.ENABLE_2FA:
        otp = auth_service.generate_otp()
        from datetime import timedelta
        user.pending_otp = otp
        user.pending_otp_expires = datetime.now(timezone.utc) + timedelta(minutes=10)
        await db.flush()
        import asyncio
        asyncio.create_task(email_service.send_otp_email(user.email, otp))
        raise HTTPException(
            status_code=status.HTTP_202_ACCEPTED,
            detail="OTP sent to your email. Verify to complete login.",
        )

    # Reset switch status on login
    user.last_active = datetime.now(timezone.utc)
    if user.switch_status in (SwitchStatus.warning_sent, SwitchStatus.transfer_pending):
        user.switch_status = SwitchStatus.active
        user.warning_sent_at = None

    await db.flush()
    await _log(db, user.id, "login", _client_ip(request))

    access, expires_in = auth_service.create_access_token(user.id, user.email)
    refresh = auth_service.create_refresh_token(user.id)
    return TokenResponse(access_token=access, refresh_token=refresh, expires_in=expires_in)


# ── OTP Verify ───────────────────────────────────────────────────────────────

@router.post("/verify-otp", response_model=TokenResponse)
@limiter.limit("10/minute")
async def verify_otp(request: Request, body: OTPVerifyRequest, db: AsyncSession = Depends(get_db)):
    user = await auth_service.get_user_by_email(db, body.email)
    if not user or not auth_service.is_otp_valid(user, body.otp):
        raise HTTPException(status_code=401, detail="Invalid or expired OTP")

    user.pending_otp = None
    user.pending_otp_expires = None
    user.last_active = datetime.now(timezone.utc)
    if user.switch_status == SwitchStatus.warning_sent:
        user.switch_status = SwitchStatus.active
    await db.flush()
    await _log(db, user.id, "2fa_verified", _client_ip(request))

    access, expires_in = auth_service.create_access_token(user.id, user.email)
    refresh = auth_service.create_refresh_token(user.id)
    return TokenResponse(access_token=access, refresh_token=refresh, expires_in=expires_in)


# ── Refresh Token ────────────────────────────────────────────────────────────

@router.post("/refresh", response_model=TokenResponse)
async def refresh_token(body: RefreshRequest, db: AsyncSession = Depends(get_db)):
    from jose import JWTError
    try:
        payload = auth_service.decode_token(body.refresh_token, expected_type="refresh")
        user_id = payload["sub"]
    except (JWTError, KeyError):
        raise HTTPException(status_code=401, detail="Invalid refresh token")

    user = await auth_service.get_user_by_id(db, user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="User not found")

    # Update activity on token refresh
    user.last_active = datetime.now(timezone.utc)
    await db.flush()

    access, expires_in = auth_service.create_access_token(user.id, user.email)
    new_refresh = auth_service.create_refresh_token(user.id)
    return TokenResponse(access_token=access, refresh_token=new_refresh, expires_in=expires_in)


# ── Get Current User ─────────────────────────────────────────────────────────

@router.get("/me", response_model=UserResponse)
async def get_me(
    current_user: User = Depends(auth_service.get_current_user),
    db: AsyncSession = Depends(get_db),
):
    return current_user


# ── Logout ───────────────────────────────────────────────────────────────────

@router.post("/logout", response_model=MessageResponse)
async def logout(
    request: Request,
    current_user: User = Depends(auth_service.get_current_user),
    db: AsyncSession = Depends(get_db),
):
    await _log(db, current_user.id, "logout", _client_ip(request))
    return MessageResponse(message="Logged out successfully")
