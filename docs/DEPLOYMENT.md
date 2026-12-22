# AI Agent Hunter — Production Deployment Guide

Deployment configs included:
- [backend/Dockerfile](../backend/Dockerfile) — FastAPI + Git + Node/npm + Bandit + Semgrep + Gitleaks + OSV-Scanner + Trivy
- [frontend/Dockerfile](../frontend/Dockerfile) & [frontend/nginx.conf](../frontend/nginx.conf) — Vite static build + Nginx proxy
- [frontend/vercel.json](../frontend/vercel.json) — Vercel SPA rewrite
- [render.yaml](../render.yaml) — Render Blueprint (Backend Docker + Frontend Static Site)
- [docker-compose.yml](../docker-compose.yml) — 3-service stack (MongoDB 7 + Backend + Frontend)

## Option 1: Render + MongoDB Atlas (Easiest)
1. Create a free **MongoDB Atlas** M0 cluster at https://www.mongodb.com/atlas and copy `MONGODB_URI`.
2. Push this repo to GitHub (`.env` and `.local_secret` are already in `.gitignore`).
3. On https://dashboard.render.com → **New → Blueprint**, select your repo (`render.yaml` is auto-detected).
4. Set required environment variables:
   - **Backend (`ai-agent-hunter-api`)**: `MONGODB_URI`, `CORS_ORIGINS`, `ADMIN_EMAIL`, `ADMIN_PASSWORD`, `ALERT_EMAIL_TO`, `SMTP_HOST`, `SMTP_USER`, `SMTP_PASSWORD` (e.g., Gmail App Password), plus optional `GEMINI_API_KEY` & `GITHUB_TOKEN`.
   - **Frontend (`ai-agent-hunter-web`)**: `VITE_API_URL=https://<backend-url>`.

## Option 2: Vercel (Frontend) + Render/Railway (Backend) + MongoDB Atlas
- Deploy `backend/Dockerfile` on Render or Railway with the same backend env vars.
- Import `frontend/` into Vercel (Framework: **Vite**, Env: `VITE_API_URL=https://<backend-url>`).

## Option 3: VPS with Docker Compose
```bash
cp .env.example .env
# Edit .env with SECRET_KEY, ADMIN_EMAIL, ADMIN_PASSWORD, SMTP_*, CORS_ORIGINS
docker compose up -d --build
```
Front port `8080` with Caddy/Nginx + HTTPS.

