<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/shearpin-logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/shearpin-logo-light.svg" />
    <img alt="ShearPin Labs" src="assets/shearpin-logo-light.svg" height="44" />
  </picture>
</p>

# ShearPin Labs — AI Agent Control Plane (`v0.6.0`)

Dual-component runtime security and governance control plane for distributed AI agents running on laptops, lab PCs, and on-premises servers.

## Key Capabilities
1. **Asymmetric Ed25519 Policy Signing & Live Editor** — Central Control Plane signs canonical policy bundles with `CP_ED25519_PRIVATE_KEY`; edge agents verify read-only using the public key and cache policies offline in `agent_local.db`.
2. **3-Layer Execution Gate + Real `LLMJudge`** — Layer 1 deterministic rules (<5 ms), Layer 2 fail-closed `LLMJudge` supporting local **Ollama** (`SHEARPIN_JUDGE_PROVIDER=ollama`), **OpenAI-compatible** endpoints (`SHEARPIN_JUDGE_PROVIDER=openai_compatible`), or offline mock fallback, and Layer 3 Human-in-the-Loop (HITL) approvals.
3. **Slack & Microsoft Teams Webhook Alerts** — Non-blocking Block Kit / Adaptive Card alerts on `PENDING` HITL approvals and kill-switch state changes (`CP_SLACK_WEBHOOK_URL`, `CP_TEAMS_WEBHOOK_URL`).
4. **Expanded Shadow AI Discovery** — Best-effort local probes for **Ollama**, **LM Studio**, **vLLM**, **text-generation-webui**, local **MCP server** configurations (names only), and AI API key **environment variable presence** (never raw secrets).
5. **Per-Agent Unique API Keys & Enrollment Tokens** — Admins mint one-time enrollment tokens (`POST /v1/admin/enrollment-tokens`); agents exchange them via `POST /v1/agents/enroll` for revocable, SHA-256-hashed, identity-bound `sp_agt_*` keys persisted locally.
6. **PostgreSQL + Alembic Migrations** — Runs zero-config on SQLite WAL by default, or switches to production PostgreSQL via `CP_DATABASE_URL` with Alembic schema migrations (`alembic upgrade head`) and PostgreSQL advisory locks preserving strict linear SHA-256 audit hash chaining.
7. **Real-Time SSE & WebSocket Push** — Sub-second delivery of kill-switch toggles, Ed25519 policy update triggers, and HITL resolutions over `/v1/agents/{agent_id}/events` (SSE) and `/v1/agents/{agent_id}/ws` (WebSocket), plus live Admin Dashboard updates over `/v1/admin/events`.
8. **SHA-256 Hash-Chained Audit Ledger & CSV Export** — Tamper-evident audit trail verifiable via `GET /v1/admin/audit/verify`.

## Option A: Run with Docker Compose
```bash
# Default SQLite WAL mode
docker compose up --build

# Optional PostgreSQL mode
CP_DATABASE_URL=postgresql+psycopg://shearpin:shearpin-dev-password@postgres:5432/shearpin \
  docker compose --profile postgres up --build
```
- **Admin Dashboard:** http://127.0.0.1:8000/ (default dev key: `dev-admin-key-change-me`)
- **Swagger API Docs:** http://127.0.0.1:8000/docs
- Stop and clean up: `docker compose down` (add `-v` to wipe persistent volumes).

## Option B: Run Locally
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
pip install -e ".[postgres,dev]"
```
- **Run Alembic Migrations (optional for Postgres/SQLite):**
  ```bash
  alembic upgrade head
  ```
- **Terminal 1 (Control Plane):** `uvicorn server.api:app --reload --port 8000`
- **Terminal 2 (Demo Agent):** `python -m agent.demo_agent`
- **Tests:** `pytest`

## v3 Configuration Environment Variables
- **Server:**
  - `CP_DATABASE_URL` — Optional SQLAlchemy URL (e.g. `postgresql+psycopg://user:pass@host:5432/shearpin`); omit for SQLite WAL (`CP_DB_PATH`)
  - `CP_ADMIN_API_KEY` / `CP_AGENT_API_KEY` — Admin key and optional legacy shared agent key
  - `CP_ALLOW_LEGACY_AGENT_KEY` — Set `false` in production to enforce per-agent enrolled keys only
  - `CP_ED25519_PRIVATE_KEY` / `CP_ED25519_PUBLIC_KEY` — Base64 Ed25519 signing keypair
  - `CP_SLACK_WEBHOOK_URL` / `CP_TEAMS_WEBHOOK_URL` / `CP_DASHBOARD_URL` — Alert webhooks
- **Agent:**
  - `CP_ENROLLMENT_TOKEN` — One-time enrollment token for bootstrapping a unique per-agent key
  - `SHEARPIN_JUDGE_PROVIDER` — `mock` (default), `ollama`, or `openai_compatible`
  - `SHEARPIN_JUDGE_MODEL` — e.g. `llama3.1:8b` or `gpt-4o-mini`
  - `SHEARPIN_JUDGE_OLLAMA_URL` — Default `http://127.0.0.1:11434`
  - `SHEARPIN_JUDGE_BASE_URL` / `SHEARPIN_JUDGE_API_KEY` — OpenAI-compatible endpoint & key
