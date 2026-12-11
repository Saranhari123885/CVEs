# Installation Guide

## Option A: Local Development (Windows / macOS / Linux)

### 1. Backend Setup
```powershell
cd techstack-cve-watch\backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Copy `.env.example` to `.env` in `techstack-cve-watch/` and set a strong `JWT_SECRET_KEY` and `BOOTSTRAP_ADMIN_PASSWORD`:
```powershell
Copy-Item ..\.env.example ..\.env
alembic upgrade head
uvicorn app.main:app --host 127.0.0.1 --port 8000
```
On first boot, the backend automatically seeds categories, feeds, the bootstrap Administrator user, and imports `data/raw_inventory.txt` (7,042 packages extracted from `Inventary.xlsx`).

### 2. Frontend Setup
```powershell
cd techstack-cve-watch\frontend
npm install
npm run dev
```
Open `http://localhost:5173` in your browser and sign in with your bootstrap admin credentials.

## Option B: Production Internal Server (Docker Compose + PostgreSQL + Nginx)

1. Copy `.env.example` to `.env` and configure:
   - Strong `POSTGRES_PASSWORD`
   - Random 64-hex `JWT_SECRET_KEY`
   - Strong `BOOTSTRAP_ADMIN_PASSWORD`
   - `ALLOWED_ORIGINS=https://cve-watch.internal`
2. Place internal TLS certificates in `deployment/reverse-proxy/certs/` (`server.crt`, `server.key`) and uncomment the `443` server block in `deployment/reverse-proxy/nginx.conf` and the volume mount in `docker-compose.yml`.
3. Start the stack:
```bash
docker compose up -d --build
```
4. Verify health:
```bash
curl -k https://cve-watch.internal/health
```

