# ShearPin Labs — ShearPin Labs Control Plane (MVP v0.3) (Background Polling + Docker Compose)

Includes:
1. **Background Polling Loop (`SupervisorDaemon.start_background_sync`)** — periodically sends heartbeats, checks the **Kill-Switch**, verifies & pulls **HMAC-SHA256 signed policy bundles**, flushes buffered audit logs, and polls pending HITL approvals (automatically executing approved calls via callback).
2. **API Key Auth** (`X-API-Key`) separating **Agent** (`CP_AGENT_API_KEY`) and **Admin** (`CP_ADMIN_API_KEY`) endpoints.
3. **Admin Web Dashboard** at `http://127.0.0.1:8000/`.
4. **Docker Compose** setup spinning up the Control Plane server (with persistent SQLite volume) and a simulated remote agent (`lab-pc-01`).

## Option A: Run with Docker Compose
```bash
docker compose up --build
```
- **Admin Dashboard:** http://127.0.0.1:8000/ (default dev key: `dev-admin-key-change-me`)
- **Swagger API Docs:** http://127.0.0.1:8000/docs
- Stop and clean up: `docker compose down` (add `-v` to wipe the SQLite volume).

## Option B: Run Locally in VS Code / PyCharm
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```
- **Terminal 1:** `uvicorn server.api:app --reload --port 8000`
- **Terminal 2:** `python -m agent.demo_agent`
- **Tests:** `pytest`
