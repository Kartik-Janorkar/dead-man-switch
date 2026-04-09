# 🔒 Security Architecture — Automated Secure Vault

## Zero-Knowledge Encryption

This system is designed so that the **server never possesses the ability to decrypt your files**.

### Encryption Flow

```
Your Password
     │
     ▼ PBKDF2-SHA256
     │  iterations : 100,000
     │  salt       : 32-byte random (generated at signup, stored in DB — public info)
     │  output     : 256-bit AES key
     ▼
Derived AES-256-GCM Key (exists only in your browser's memory)
     │
     ▼ AES-256-GCM (random 96-bit IV per file)
     │  input  : plaintext file bytes
     │  output : ciphertext + 128-bit auth tag
     ▼
Encrypted Blob  ──────────────────────────► Server stores this
IV (base64)     ──────────────────────────► Server stores this (metadata)
Salt (hex)      ──────────────────────────► Server stores this (metadata)
```

**What the server stores:**
- ✅ Ciphertext blob (useless without key)
- ✅ AES-GCM IV (required for decryption, not secret)
- ✅ PBKDF2 salt (required for key derivation, not secret)
- ✅ Password hash (bcrypt, irreversible)

**What the server NEVER stores:**
- ❌ Plaintext files
- ❌ AES key
- ❌ Your plaintext password

---

## Authentication Security

### Password Storage
- **Algorithm**: bcrypt with 12 work-factor rounds
- **Salt**: bcrypt generates and embeds a unique salt per password
- **Timing-safe**: passlib's `verify()` uses constant-time comparison

### JWT Tokens
- **Access token**: 30-minute lifespan, HS256 signed
- **Refresh token**: 7-day lifespan, unique JTI (JWT ID) for revocation
- **Type checking**: Tokens validated for expected type (`access` vs `refresh`)
- **Storage**: Access token in `sessionStorage`, refresh in `localStorage`

### Password ≠ Encryption Key
Your login password is hashed with bcrypt for auth.  
Your encryption key is **independently derived** via PBKDF2 from the same password.  
Even if an attacker stole the bcrypt hash, they could not derive your encryption key without knowing the plaintext password.

---

## Network Security

| Measure | Implementation |
|---|---|
| HTTPS/TLS | Enforced in production via HSTS header (`max-age=63072000`) |
| CORS | Restricted to explicit frontend origins only |
| CSP | Strict Content-Security-Policy prevents XSS |
| X-Frame-Options | `DENY` — prevents clickjacking |
| X-Content-Type-Options | `nosniff` — prevents MIME sniffing |
| Server header removal | Server fingerprint hidden |

---

## Rate Limiting & Brute Force Protection

- **Global**: 60 requests/minute per IP
- **Auth endpoints**: 10 requests/minute per IP on `/auth/login`, `/auth/signup`
- **Trigger endpoint**: 3 requests/hour per IP on `/switch/trigger`
- **429 responses** with Retry-After header via slowapi middleware

After 10 failed login attempts per minute, the IP is rate-limited.  
Combine with a reverse proxy (Cloudflare, nginx) for additional protection.

---

## Transfer Security

### Download Tokens
- **Generation**: `secrets.token_urlsafe(48)` — 288 bits of entropy
- **Single-use**: Token `used` flag set atomically on first valid access
- **Expiring**: 24-hour validity from creation (configurable)
- **Scoped**: Bound to specific user_id in database

### Transfer to Trusted Contact
The trusted contact receives:
1. A signed, expiring download URL
2. The owner's PBKDF2 salt (public — needed to derive key)

They **do not receive any key**. They must know the owner's password.  
Decryption happens purely in their browser.

---

## Database Security

- **ORM**: SQLAlchemy — parameterized queries, no string interpolation → SQL injection resistant
- **Sensitive fields**: password_hash (bcrypt), key_salt (public PBKDF2 param)
- **Cascade deletes**: Files deleted when user is deleted
- **Soft deletes**: `is_deleted` flag on files — physical deletion on command

---

## Threat Model

| Threat | Mitigation |
|---|---|
| Server breach / DB dump | Attacker gets only ciphertext + bcrypt hashes. Files undecryptable without password. |
| File storage breach | Only ciphertext blobs on disk. Useless without key. |
| Man-in-the-middle | HTTPS/TLS + HSTS. |
| Brute force login | Rate limiting + bcrypt (12 rounds ≈ 250ms per attempt). |
| XSS | CSP headers + input escaping in frontend. |
| CSRF | JWT-based auth (not cookie-based) — CSRF impossible for API. |
| Token theft | Short-lived access tokens (30m). Refresh token rotation. |
| Trusted contact malice | No mitigation — inherent trust relationship. Choose wisely. |
| Password loss | **No recovery possible.** This is by design (zero-knowledge). |

---

## Known Limitations

1. **Password loss = permanent data loss.** No recovery mechanism exists by design.
2. **Trusted contact requires the password.** If the owner never shared it, transfer is useless.
3. **Client-side JS trust.** Users must trust the served JS. Mitigated by open-source code + CSP.
4. **No perfect forward secrecy** on file keys — same PBKDF2-derived key used for all files.
5. **Scheduler precision**: Inactivity checks run hourly. Transfer may occur up to 1 hour late.

---

## Recommendations for Production

- [ ] Use a strong random `JWT_SECRET_KEY` (32+ bytes)
- [ ] Enable HTTPS via reverse proxy (Cloudflare, nginx + Let's Encrypt)
- [ ] Use PostgreSQL instead of SQLite
- [ ] Set `DEBUG=false` (disables /docs, /openapi.json)
- [ ] Use S3-compatible storage for file blobs
- [ ] Monitor failed login attempts in `activity_logs`
- [ ] Set `AUTO_DELETE_AFTER_TRANSFER=true` if desired
- [ ] Rotate JWT_SECRET_KEY periodically (invalidates all tokens)
