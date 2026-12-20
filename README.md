# VULKN

**AI-Powered Web Application Security Scanner**

## Team

| Name     | Role                       |
| -------- | -------------------------- |
| Yuvraj   | ML / AI Engineer           |
| Nitish   | Backend / Scanner Engineer |
| Sayantan | DevOps / Cloud Engineer    |
| Shreyasi | Frontend / Auth Engineer   |

---

## Architecture

- **Frontend (`frontend/`)**: Multi-page React UI (Auth, Security Dashboard, Scan Launcher, Scan History, Report Viewer, Account Settings).
- **Backend API ([main.py](main.py), `routers/`, `auth_service/`)**: FastAPI service handling JWT authentication (`bcrypt` + `PyJWT`), scan lifecycle endpoints, and PDF report exports.
- **Orchestrator & Worker (`orchestrator/`, [tasks.py](tasks.py))**: Celery + Redis worker that validates/crawls target URLs, executes 7 scanners (`sqli_scan`, `xss_scan`, `csrf_scan`, `dir_traversal`, `headers_scan`, `weak_auth`, `port_scan`), enriches findings via the AI service, and persists data to PostgreSQL and MongoDB.
- **AI Service (`ai_service/`)**: FastAPI microservice providing Isolation Forest anomaly detection (`/classify`), rule-based response analysis (`/classify-response`), payload classification (`/classify-payload`), NLP/regex entity extraction (`/analyze-nlp`), and CVSS severity scoring (`/score`, `/severity`).
- **PDF Reports (`report_generator/`)**: Generates downloadable PDF assessment reports via `fpdf2` tracked in PostgreSQL `reports`.
- **Infrastructure (`infra/`, `Dockerfile.backend`, `ai_service/Dockerfile`, `frontend/Dockerfile`)**: PostgreSQL 16, Redis 7, and MongoDB 7 via Docker Compose.

---

## Quick Start (Local Development)

1. Copy `.env.example` to `.env` and fill in your credentials and `JWT_SECRET`.
2. Start databases:
   ```bash
   docker compose -f infra/docker-compose.dev.yml --env-file .env up -d
   ```
3. Install Python dependencies in a virtual environment and start the services:
   ```bash
   uvicorn ai_service.main:app --port 8001
   uvicorn main:app --port 8000
   celery -A tasks.celery_app worker --pool=solo --loglevel=info   # --pool=solo on Windows
   ```
4. Start the React frontend:
   ```bash
   cd frontend && npm install && npm start
   ```

Or run the entire stack with Docker Compose:
```bash
docker compose -f infra/docker-compose.yml --env-file .env up --build -d
```

## Running Tests

```bash
pytest tests/ -v
cd frontend && npm test -- --watchAll=false
```
