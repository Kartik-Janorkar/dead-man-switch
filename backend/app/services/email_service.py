from __future__ import annotations

import logging
import smtplib
import ssl
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Optional

from app.config import settings

logger = logging.getLogger(__name__)


# ── Email Templates ──────────────────────────────────────────────────────────

def _base_template(title: str, body: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>{title}</title>
  <style>
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{ background: #0d0d0f; font-family: 'Segoe UI', Arial, sans-serif; color: #e2e8f0; }}
    .wrapper {{ max-width: 600px; margin: 0 auto; padding: 40px 20px; }}
    .card {{ background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
             border: 1px solid rgba(99,102,241,0.3); border-radius: 16px; padding: 40px; }}
    .logo {{ font-size: 24px; font-weight: 700; color: #818cf8; margin-bottom: 24px; }}
    .skull {{ font-size: 36px; margin-bottom: 12px; }}
    h1 {{ font-size: 22px; font-weight: 700; color: #e2e8f0; margin-bottom: 16px; }}
    p {{ font-size: 15px; line-height: 1.7; color: #94a3b8; margin-bottom: 12px; }}
    .btn {{ display: inline-block; background: linear-gradient(135deg, #6366f1, #8b5cf6);
            color: white; text-decoration: none; padding: 14px 28px; border-radius: 10px;
            font-weight: 600; font-size: 15px; margin: 20px 0; }}
    .warning {{ background: rgba(251,191,36,0.1); border: 1px solid rgba(251,191,36,0.3);
                border-radius: 8px; padding: 12px 16px; margin: 16px 0; color: #fbbf24; }}
    .footer {{ margin-top: 32px; font-size: 12px; color: #475569; text-align: center; }}
    .divider {{ border: none; border-top: 1px solid rgba(99,102,241,0.2); margin: 24px 0; }}
  </style>
</head>
<body>
  <div class="wrapper">
    <div class="card">
      <div class="logo">🔒 Automated Secure Vault</div>
      {body}
    </div>
    <div class="footer">
      This is an automated security notification. Do not reply to this email.<br>
      © Automated Secure Vault — Your digital estate, secured.
    </div>
  </div>
</body>
</html>"""


def _welcome_body(email: str) -> str:
    return f"""
    <h1>Welcome to Automated Secure Vault 🔐</h1>
    <p>Your account <strong>{email}</strong> has been created successfully.</p>
    <p>Your files are protected with <strong>AES-256 encryption</strong>. 
    Your encryption key is derived from your password — we never see it.</p>
    <div class="warning">
      ⚠️ <strong>Important:</strong> If you forget your password, your files 
      cannot be recovered. Store it safely.
    </div>
    <p>Get started by uploading files and setting a trusted contact on your dashboard.</p>
    <hr class="divider">
    <p>Your automated secure vault is now <strong>active</strong>. Stay logged in to keep it active.</p>
    """


def _warning_body(email: str, hours_inactive: int, login_url: str) -> str:
    return f"""
    <h1>⚠️ Inactivity Warning</h1>
    <div class="warning">
      You have been inactive for <strong>{hours_inactive} hours</strong>.
    </div>
    <p>If you do not log in within the next <strong>24 hours</strong>, 
    your encrypted files will be sent to your trusted contact.</p>
    <p>Click the button below to confirm you're still active:</p>
    <a href="{login_url}" class="btn">I'm Still Alive — Login Now</a>
    <p>If you cannot click the button, visit: {login_url}</p>
    <hr class="divider">
    <p style="color:#ef4444">If you did NOT set up Automated Secure Vault, 
    please login immediately and review your account security.</p>
    """


def _transfer_body(
    owner_email: str,
    file_count: int,
    download_url: str,
    expires_hours: int,
    key_salt: str,
) -> str:
    return f"""
    <h1>📦 Files Ready for Download</h1>
    <p>You have been designated as a <strong>trusted contact</strong> by 
    <strong>{owner_email}</strong> on Automated Secure Vault.</p>
    <p>They have been inactive for an extended period. 
    Their <strong>{file_count} encrypted file(s)</strong> have been made available to you.</p>
    <div class="warning">
      🔑 <strong>You will need their password</strong> to decrypt the files.
      The decryption happens entirely in your browser — we never see the password.
    </div>
    <a href="{download_url}" class="btn">Access & Decrypt Files</a>
    <p>This link expires in <strong>{expires_hours} hours</strong>.</p>
    <hr class="divider">
    <p style="font-size:12px; color:#475569;">
      Key derivation salt: <code style="color:#818cf8">{key_salt[:16]}...{key_salt[-8:]}</code><br>
      (This is public information required for decryption only)
    </p>
    """


def _otp_body(otp: str) -> str:
    return f"""
    <h1>🔑 Your Login Code</h1>
    <p>Use the following one-time code to complete your login:</p>
    <div style="background:rgba(129,140,248,0.1); border:1px solid rgba(129,140,248,0.3);
                border-radius:12px; padding:24px; text-align:center; margin:20px 0;">
      <span style="font-size:40px; font-weight:800; letter-spacing:12px; color:#818cf8;">
        {otp}
      </span>
    </div>
    <p>This code expires in <strong>10 minutes</strong>.</p>
    <div class="warning">⚠️ Never share this code with anyone.</div>
    """


# ── SMTP Sender ──────────────────────────────────────────────────────────────

def _send_email_sync(to: str, subject: str, html_body: str) -> None:
    """Send email synchronously via SMTP."""
    if not settings.SMTP_USERNAME or not settings.SMTP_PASSWORD:
        print(f"EMAIL ERROR: SMTP credentials missing! Username: {settings.SMTP_USERNAME}, Password length: {len(settings.SMTP_PASSWORD) if settings.SMTP_PASSWORD else 0}", flush=True)
        logger.warning("SMTP not configured — email NOT sent to %s (subject: %s)", to, subject)
        if settings.DEBUG:
            logger.info("=== DEV EMAIL (not sent) ==================")
            logger.info("To: %s | Subject: %s", to, subject)
            logger.info("===========================================")
        return

    print(f"Attempting to send email to {to} using {settings.SMTP_USERNAME}", flush=True)

    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = f"{settings.EMAIL_FROM_NAME} <{settings.EMAIL_FROM}>"
    msg["To"] = to
    msg.attach(MIMEText(html_body, "html", "utf-8"))

    try:
        ctx = ssl.create_default_context()
        if settings.SMTP_TLS:
            print("Connecting via TLS to port 587...", flush=True)
            with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT) as server:
                server.ehlo()
                server.starttls(context=ctx)
                print("Logging into SMTP...", flush=True)
                server.login(settings.SMTP_USERNAME, settings.SMTP_PASSWORD)
                print("Sending message...", flush=True)
                server.send_message(msg)
        else:
            print("Connecting via SSL...", flush=True)
            with smtplib.SMTP_SSL(settings.SMTP_HOST, settings.SMTP_PORT, context=ctx) as server:
                server.login(settings.SMTP_USERNAME, settings.SMTP_PASSWORD)
                server.send_message(msg)
        print("EMAIL SUCCESS: Email successfully sent!", flush=True)
        logger.info("Email sent to %s — %s", to, subject)
    except Exception as exc:
        print(f"CRITICAL EMAIL EXCEPTION: {exc}", flush=True)
        logger.error("Failed to send email to %s: %s", to, exc)
        raise


# ── Public API ───────────────────────────────────────────────────────────────

async def send_welcome_email(to: str) -> None:
    import asyncio
    body = _base_template("Welcome to Automated Secure Vault", _welcome_body(to))
    await asyncio.to_thread(_send_email_sync, to, "Welcome to Automated Secure Vault 🔐", body)


async def send_warning_email(to: str, hours_inactive: int, frontend_url: str) -> None:
    import asyncio
    login_url = f"{frontend_url}/index.html"
    body = _base_template(
        "Inactivity Warning — Automated Secure Vault",
        _warning_body(to, hours_inactive, login_url),
    )
    await asyncio.to_thread(
        _send_email_sync, to,
        f"⚠️ Inactivity Warning — Login within 24 hours", body
    )


async def send_transfer_email(
    to: str,
    owner_email: str,
    file_count: int,
    download_url: str,
    expires_hours: int,
    key_salt: str,
) -> None:
    import asyncio
    body = _base_template(
        "Files Ready — Automated Secure Vault",
        _transfer_body(owner_email, file_count, download_url, expires_hours, key_salt),
    )
    await asyncio.to_thread(
        _send_email_sync, to,
        f"📦 {owner_email}'s files are ready for download", body
    )


async def send_otp_email(to: str, otp: str) -> None:
    import asyncio
    body = _base_template("Your Login Code — Automated Secure Vault", _otp_body(otp))
    await asyncio.to_thread(_send_email_sync, to, "🔑 Your Automated Secure Vault Login Code", body)
