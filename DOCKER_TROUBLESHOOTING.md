# TechStack CVE Watch — Docker & PostgreSQL Troubleshooting

| Symptom / Error | Cause | Solution |
| --- | --- | --- |
| `'docker' is not recognized` | Docker Desktop is not installed or not in `PATH` | Install WSL 2 (`wsl --install`) + Docker Desktop, restart Windows, and launch Docker Desktop. |
| `error during connect: ... dockerDesktopLinuxEngine: The system cannot find the file specified` | Docker Desktop is installed, but the engine is stopped | Open **Docker Desktop** from Start Menu and wait until the bottom-left status is green (**Engine running**). |
| `Bind for 0.0.0.0:80 failed: port is already allocated` | Windows IIS / System process occupies port 80 | Default Compose uses `FRONTEND_HTTP_PORT=8080` (`http://localhost:8080`). Change `FRONTEND_HTTP_PORT` in `.env` if needed. |
| `password authentication failed for user "cvewatch"` | `pgdata` volume was initialized earlier with a different `POSTGRES_PASSWORD` | Either restore the original `POSTGRES_PASSWORD` in `.env` or (dev only, wipes DB) run `docker compose down -v` and `docker compose up -d`. |
| `413 Request Entity Too Large` on inventory upload | Nginx upload body size limit too small | Already fixed in `nginx.conf` & `nginx.prod.conf` with `client_max_body_size 25m;`. Rebuild frontend image (`docker compose up -d --build frontend`). |
| `CORS error` when accessing UI on port 8080 | `ALLOWED_ORIGINS` missing UI origin | Ensure `.env` includes `http://localhost:8080,http://127.0.0.1:8080` (already default in `.env.example` and `docker-compose.yml`). |
| `PRODUCTION SAFETY ERROR` on backend startup | `APP_ENV=production` with placeholder secrets or SQLite | Set strong `JWT_SECRET_KEY`, `BOOTSTRAP_ADMIN_PASSWORD`, `DEBUG=false`, and PostgreSQL `DATABASE_URL` in `.env`. |

