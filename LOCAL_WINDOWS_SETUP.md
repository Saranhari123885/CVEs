# TechStack CVE Watch — Local Windows Setup Guide

You can run TechStack CVE Watch on Windows in **two ways**:
1. **Docker Compose + PostgreSQL** (recommended full-stack container setup — requires Docker Desktop + WSL 2).
2. **Native Python + Node.js (SQLite)** (works immediately on your laptop right now without Docker).

---

## Option A: Install & Start Docker Desktop on Windows (For PostgreSQL + Full Compose)

Current laptop check observed:
- `docker`: Not installed
- `wsl --version`: Windows Subsystem for Linux is not installed

### Official Installation Steps (Run as Administrator when ready)
1. **Enable WSL 2** in an Administrator PowerShell:
   ```powershell
   wsl --install
   ```
   Restart Windows when prompted.
2. **Download and install Docker Desktop for Windows** from the official Docker site:
   https://docs.docker.com/desktop/setup/install/windows-install/
3. **Start Docker Desktop** from the Start Menu and wait until the status bar shows **Engine running**.
4. **Verify Docker & WSL** in a new PowerShell window:
   ```powershell
   wsl --version
   docker --version
   docker compose version
   docker info
   ```
5. **Create `.env` and start TechStack CVE Watch**:
   ```powershell
   cd c:\Users\samud\Downloads\CVE\techstack-cve-watch
   Copy-Item .env.example .env
   docker compose config
   docker compose up -d --build
   ```
   - **Frontend URL**: `http://localhost:8080`
   - **Backend Health**: `http://127.0.0.1:8000/health`

*(Note: A separate Windows PostgreSQL installation is **not** required—Docker Compose runs `postgres:16-alpine` inside container `cvewatch-postgres`.)*

---

## Option B: Run Natively on Windows Without Docker (Available Right Now)

Python `3.12.10` and Node.js `v22.15.0` are already installed and verified.

```powershell
# Terminal 1 — Backend (SQLite cvewatch.db)
cd c:\Users\samud\Downloads\CVE\techstack-cve-watch
Copy-Item .env.example .env
cd backend
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8001

# Terminal 2 — Frontend (Vite dev server)
cd c:\Users\samud\Downloads\CVE\techstack-cve-watch\frontend
npm run dev
```
- **Frontend URL**: `http://localhost:5173`
- **Backend URL**: `http://127.0.0.1:8001` *(Port `8001` avoids Windows `WinError 10013` permission blocks on port `8000`)*

