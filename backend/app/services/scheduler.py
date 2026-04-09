from __future__ import annotations

import logging
from datetime import datetime, timezone

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.interval import IntervalTrigger
from sqlalchemy import select

from app.config import settings

logger = logging.getLogger(__name__)

scheduler = AsyncIOScheduler(timezone="UTC")


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


async def _check_inactivity() -> None:
    """
    Runs every hour. Checks all active users:
      - >= WARNING_AFTER_HOURS inactive  → send warning email
      - >= TRANSFER_AFTER_HOURS inactive → execute transfer
    """
    # Import here to avoid circular imports at module load
    from app.database import AsyncSessionLocal
    from app.models.user import SwitchStatus, User
    from app.services import email_service, file_service, crypto_service
    from app.models.activity_log import ActivityLog

    logger.info("[Scheduler] Running inactivity check at %s", _now_utc().isoformat())

    async with AsyncSessionLocal() as db:
        result = await db.execute(
            select(User).where(
                User.switch_status.in_([SwitchStatus.active, SwitchStatus.warning_sent]),
                User.is_active == True,
            )
        )
        users = list(result.scalars().all())
        logger.info("[Scheduler] Checking %d users", len(users))

        for user in users:
            last_active = user.last_active
            if last_active.tzinfo is None:
                last_active = last_active.replace(tzinfo=timezone.utc)

            hours_inactive = (_now_utc() - last_active).total_seconds() / 3600
            logger.debug(
                "[Scheduler] User %s: %.1f hours inactive, status=%s",
                user.email, hours_inactive, user.switch_status,
            )

            # ── TRANSFER PHASE ────────────────────────────────────────────
            if (
                hours_inactive >= settings.TRANSFER_AFTER_HOURS
                and user.switch_status == SwitchStatus.warning_sent
            ):
                if not user.trusted_email:
                    logger.warning(
                        "[Scheduler] User %s has no trusted contact — skipping transfer",
                        user.email,
                    )
                    # Mark as transfer_pending but don't send
                    user.switch_status = SwitchStatus.transfer_pending
                    await _log_event(db, user.id, "transfer_skipped", "No trusted contact")
                    continue

                logger.info(
                    "[Scheduler] Initiating transfer for user %s → %s",
                    user.email, user.trusted_email,
                )

                # Create transfer download token (valid for 24h)
                token_obj = await crypto_service.create_download_token(
                    db, user.id, file_id=None, expire_hours=settings.DOWNLOAD_TOKEN_EXPIRE_HOURS
                )
                file_count = await file_service.count_user_files(db, user.id)

                download_url = (
                    f"{settings.FRONTEND_URL}/transfer.html"
                    f"?token={token_obj.token}&salt={user.key_salt}"
                )

                try:
                    await email_service.send_transfer_email(
                        to=user.trusted_email,
                        owner_email=user.email,
                        file_count=file_count,
                        download_url=download_url,
                        expires_hours=settings.DOWNLOAD_TOKEN_EXPIRE_HOURS,
                        key_salt=user.key_salt,
                    )
                    user.switch_status = SwitchStatus.transferred
                    user.transferred_at = _now_utc()
                    await _log_event(
                        db, user.id, "transfer_complete",
                        f"Sent to {user.trusted_email}, token={token_obj.token[:8]}...",
                    )

                    if settings.AUTO_DELETE_AFTER_TRANSFER:
                        deleted = await file_service.delete_all_user_files(db, user.id)
                        await _log_event(
                            db, user.id, "files_auto_deleted",
                            f"Auto-deleted {deleted} files after transfer",
                        )
                        logger.info(
                            "[Scheduler] Auto-deleted %d files for user %s", deleted, user.email
                        )
                except Exception as exc:
                    logger.error(
                        "[Scheduler] Transfer email failed for %s: %s", user.email, exc
                    )
                    await _log_event(db, user.id, "transfer_failed", str(exc))

            # ── WARNING PHASE ─────────────────────────────────────────────
            elif (
                hours_inactive >= settings.WARNING_AFTER_HOURS
                and user.switch_status == SwitchStatus.active
            ):
                logger.info("[Scheduler] Sending warning email to %s", user.email)
                try:
                    await email_service.send_warning_email(
                        to=user.email,
                        hours_inactive=int(hours_inactive),
                        frontend_url=settings.FRONTEND_URL,
                    )
                    user.switch_status = SwitchStatus.warning_sent
                    user.warning_sent_at = _now_utc()
                    await _log_event(
                        db, user.id, "warning_sent",
                        f"User inactive for {hours_inactive:.1f} hours",
                    )
                except Exception as exc:
                    logger.error(
                        "[Scheduler] Warning email failed for %s: %s", user.email, exc
                    )

        await db.commit()

    logger.info("[Scheduler] Inactivity check complete")


async def _log_event(db, user_id: str, event_type: str, detail: str | None = None) -> None:
    from app.models.activity_log import ActivityLog
    log = ActivityLog(user_id=user_id, event_type=event_type, detail=detail)
    db.add(log)
    await db.flush()


def start_scheduler() -> None:
    scheduler.add_job(
        _check_inactivity,
        trigger=IntervalTrigger(hours=1),
        id="inactivity_check",
        name="Automated Secure Vault — Inactivity Check",
        replace_existing=True,
        max_instances=1,
    )
    scheduler.start()
    logger.info("[Scheduler] Started — checking every 1 hour")


def stop_scheduler() -> None:
    if scheduler.running:
        scheduler.shutdown(wait=False)
        logger.info("[Scheduler] Stopped")
