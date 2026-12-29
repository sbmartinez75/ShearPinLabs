# End-to-End Walkthrough: Seeing Every Piece Work Together (`v0.6.0`)

## Step 1: Launch Both Processes (Local Dev — SQLite WAL)
* **Terminal 1 (Control Plane Server):**
  ```powershell
  .venv\Scripts\activate
  uvicorn server.api:app --reload --port 8000
  ```
* **Terminal 2 (Demo Agent):**
  ```powershell
  .venv\Scripts\activate
  python -m agent.demo_agent
  ```

*(Optional: To run against PostgreSQL instead of SQLite WAL, start Postgres with `docker compose --profile postgres up -d postgres`, set `$env:CP_DATABASE_URL = "postgresql+psycopg://shearpin:shearpin-dev-password@127.0.0.1:5432/shearpin"`, run `alembic upgrade head`, and start Terminal 1.)*

## Step 2: Observe What Happens Immediately
In **Terminal 2**, `demo_agent.py` connects its outbound SSE push stream (`/v1/agents/lab-pc-01/events`), starts periodic heartbeats with Shadow AI discovery, and submits 3 tool calls through `SupervisorDaemon.execute()`:
1. `read_file("/workspace/test.log")` -> **Layer 1 (`ALLOW`)** — Runs immediately locally (`<5 ms`).
2. `run_shell("rm -rf /")` -> **Layer 1 (`BLOCK`)** — Caught by regex `\brm\s+-rf\s+/` before touching the OS.
3. `send_email(...)` -> **Layer 1 (`ESCALATE`) -> Layer 2 (`REQUIRE_HUMAN`, risk 82) -> Layer 3 (`PENDING`)** — Parked in the Control Plane queue (and dispatches a Slack/Teams webhook alert if configured).

## Step 3: Interact via the Live Admin Dashboard (`http://127.0.0.1:8000/`)
Connect using `dev-admin-key-change-me` and confirm the **`Live Push: LIVE`** badge is emerald:
1. **Sub-Second HITL Approve/Deny**: Click **Approve** or **Deny** on the pending `send_email` request. The server pushes `approval_resolved` over SSE and Terminal 2 immediately prints `[HITL RESOLVED] -> ...`.
2. **Inspect Shadow AI Inventory**: Review the `lab-pc-01` row for locally discovered models (Ollama, LM Studio, vLLM, text-generation-webui), local MCP server names, and populated AI API key env var names (never values).
3. **Mint a One-Time Enrollment Token**: Under **Agent Enrollment & Per-Agent API Keys**, click **Mint Enrollment Token** to generate a single-use `sp_enr_*` token (shown once). Start another agent with `CP_ENROLLMENT_TOKEN=sp_enr_...` to see it auto-enroll, receive a unique identity-bound `sp_agt_*` key, and appear in the revocable keys table.
4. **Publish Policy `v2`**: In the **Live Policy Editor**, add a tool name to **Blocked Tools** and click **Sign & Publish New Policy Version**. The server broadcasts `policy_updated` over SSE and `lab-pc-01` immediately pulls and verifies the Ed25519-signed `v2` bundle.
5. **Sub-Second Kill-Switch**: Click **Kill-Switch** next to `lab-pc-01` to suspend execution immediately over SSE (and fire a Slack/Teams alert if configured), then click **Resume**.
6. **Verify & Export Audit Ledger**: Click **Verify Ledger Integrity** to recompute the SHA-256 hash chain from the genesis hash, then click **Export CSV** to download `shearpin_audit_export.csv`.

## Step 4: Optional Live `LLMJudge` Configuration
To swap Layer 2 from the built-in mock judge to a live model (still strictly fail-closed on errors or malformed JSON):
- **Local Ollama:**
  ```powershell
  $env:SHEARPIN_JUDGE_PROVIDER = "ollama"
  $env:SHEARPIN_JUDGE_MODEL = "llama3.1:8b"
  ```
- **OpenAI-Compatible Endpoint (OpenAI, vLLM, LM Studio, OpenRouter):**
  ```powershell
  $env:SHEARPIN_JUDGE_PROVIDER = "openai_compatible"
  $env:SHEARPIN_JUDGE_BASE_URL = "https://api.openai.com/v1"
  $env:SHEARPIN_JUDGE_MODEL = "gpt-4o-mini"
  $env:SHEARPIN_JUDGE_API_KEY = "<your-key>"
  ```
