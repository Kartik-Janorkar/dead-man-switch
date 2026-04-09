# 🔒 Automated Secure Vault

> **Zero-knowledge encrypted file storage with automatic trusted-contact transfer.**  
> If you go dark, your files reach the right person. Automatically.

---

## 🏗️ Architecture

```
Browser (you)
  │  AES-256-GCM encrypt file  (Web Crypto API)
  │  PBKDF2-SHA256 key from password
  ▼
FastAPI Backend  ←→  SQLite / PostgreSQL
  │  Stores ONLY ciphertext blobs
  │  Never sees plaintext or keys
  ▼
APScheduler (hourly)
  ├─ 48h inactive → Warning email to you
  └─ 72h inactive → Transfer email + signed token to trusted contact

Trusted Contact browser
  │  Download encrypted blobs via signed token
  │  Enter owner's password → key derived locally
  └─ Decrypt files in-browser
```

---

## ⚡ Quick Start (5 minutes)

### 1. Clone & Configure

```bash
cd dead-mans-switch/backend
copy .env.example .env
```

Edit `.env` — at minimum set your email credentials:

```env
SMTP_USERNAME=your_gmail@gmail.com
SMTP_PASSWORD=your_app_password    # Gmail → account → security → app passwords
EMAIL_FROM=your_gmail@gmail.com
FRONTEND_URL=http://localhost:5500
```

> **Gmail App Password**: Go to [myaccount.google.com](https://myaccount.google.com) → Security → 2-Step Verification → App Passwords

### 2. Install Backend

```bash
cd backend
python -m venv .venv

# Windows
.venv\Scripts\activate
# macOS / Linux
source .venv/bin/activate

pip install -r requirements.txt
```

### 3. Run Backend

```bash
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

API docs available at: http://localhost:8000/docs

### 4. Serve Frontend

Open a second terminal. Use any static file server:

```bash
# Option A: Python (simplest)
cd frontend
python -m http.server 5500

# Option B: VS Code Live Server (install extension, right-click index.html → Open with Live Server)

# Option C: npx
cd frontend
npx serve . -p 5500
```

Visit: **http://localhost:5500**

---

## 🐳 Docker (Full Stack)

```bash
# Copy and configure .env
copy backend\.env.example backend\.env
# Edit backend\.env with your SMTP credentials

# Start everything
docker-compose up --build

# Frontend: http://localhost:5500
# Backend:  http://localhost:8000
# API Docs: http://localhost:8000/docs
```

---

## 🔑 Environment Variables

| Variable | Default | Description |
|---|---|---|
| `JWT_SECRET_KEY` | **(required)** | Generate: `openssl rand -hex 32` |
| `DATABASE_URL` | `sqlite+aiosqlite:///./deadmans.db` | SQLite (dev) or PostgreSQL (prod) |
| `SMTP_USERNAME` | — | Email sender username |
| `SMTP_PASSWORD` | — | Email app password |
| `EMAIL_FROM` | — | From address |
| `SMTP_HOST` | `smtp.gmail.com` | SMTP server |
| `SMTP_PORT` | `587` | SMTP port |
| `WARNING_AFTER_HOURS` | `48` | Hours before warning email |
| `TRANSFER_AFTER_HOURS` | `72` | Hours before auto-transfer |
| `DOWNLOAD_TOKEN_EXPIRE_HOURS` | `24` | Token validity for trusted contact |
| `MAX_FILE_SIZE_MB` | `50` | Max upload size |
| `FRONTEND_URL` | `http://localhost:5500` | Used in email links |
| `AUTO_DELETE_AFTER_TRANSFER` | `false` | Delete files after transfer |

---

## 🧪 Testing

```bash
cd backend
pip install -r requirements.txt

# Run all tests
pytest tests/ -v

# Run specific test file
pytest tests/test_auth.py -v
pytest tests/test_files.py -v
pytest tests/test_scheduler.py -v
```

**Test coverage:**
- Auth: signup, duplicate, weak password, login, wrong password, `/me`, token refresh, 401
- Files: upload, list, download (IV header check), delete, empty file rejection
- Switch: status, check-in, trusted contact CRUD, activity log, token lifecycle, scheduler

---

## 🔄 Automated Secure Vault Flow

```
Day 0   → User uploads encrypted files, sets trusted contact
Day 2+  → User stops logging in (inactive)
Day 2   → [48h] ⚠️ Warning email sent to user: "Log in or files transfer in 24h"
          User can click link → login → switch resets to Active
Day 3   → [72h] 🔴 Transfer email sent to trusted contact with:
          - Signed, single-use download link (valid 24h)
          - PBKDF2 salt (public info, needed for key derivation)
          - Instruction to enter owner's password to decrypt

Trusted Contact downloads encrypted blobs → enters password in browser
→ PBKDF2 derives key → AES-GCM decrypts → plain files download
```

---

## 📁 Project Structure

```
dead-mans-switch/
├── backend/
│   ├── app/
│   │   ├── main.py              ← FastAPI entry, middleware, dependency overrides
│   │   ├── config.py            ← Pydantic settings
│   │   ├── database.py          ← Async SQLAlchemy session
│   │   ├── models/              ← User, File, DownloadToken, ActivityLog
│   │   ├── schemas/             ← Pydantic request/response models
│   │   ├── routers/             ← auth, files, switch API routers
│   │   ├── services/            ← auth, email, file, crypto, scheduler
│   │   └── middleware/          ← rate limiter, security headers
│   ├── tests/                   ← pytest test suites
│   ├── requirements.txt
│   ├── .env.example
│   └── Dockerfile
├── frontend/
│   ├── index.html               ← Landing/auth page
│   ├── dashboard.html           ← Main user dashboard
│   ├── transfer.html            ← Trusted contact download page
│   ├── css/style.css            ← Complete design system
│   └── js/
│       ├── api.js               ← Authenticated fetch wrapper
│       ├── crypto.js            ← AES-256-GCM Web Crypto API
│       ├── auth.js              ← Login/signup logic
│       ├── files.js             ← Upload/download/delete
│       └── dashboard.js         ← Dashboard orchestration
├── docker-compose.yml
├── nginx.conf
├── README.md
└── SECURITY.md
```

---

## 🔐 Security Design

See [SECURITY.md](./SECURITY.md) for full security architecture documentation.

**Key properties:**
- ✅ Files never uploaded in plaintext — AES-256-GCM encrypted in browser
- ✅ Server never possesses decryption key
- ✅ PBKDF2-SHA256 (100k iterations) key derivation
- ✅ bcrypt (12 rounds) password hashing
- ✅ JWT RS256 access + refresh token rotation
- ✅ Rate limiting on all endpoints (slowapi)
- ✅ Security headers (HSTS, CSP, X-Frame-Options, etc.)
- ✅ Single-use expiring download tokens
- ✅ SQL injection protected via SQLAlchemy ORM
- ✅ CORS restricted to configured frontend origin

---

## 🚀 Production Deployment

### Backend → Render / Railway

1. Set env vars in the dashboard (never commit `.env`)
2. Change `DATABASE_URL` to your PostgreSQL connection string
3. Deploy from GitHub

### Frontend → Vercel

```bash
cd frontend
vercel deploy
```

Set `FRONTEND_URL` in backend env to your Vercel URL.

---

## 📄 License

MIT — use freely, audit thoroughly, patch responsibly.
