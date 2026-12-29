# ShearPin Labs Control Plane v3 — File-by-File Guide (`v0.6.0`)

## Root, Packaging & Migrations
* **`pyproject.toml`** — Defines package metadata (`shearpin-control-plane` v0.6.0), core dependencies (`fastapi`, `uvicorn[standard]`, `httpx`, `pydantic`, `cryptography`), optional `[postgres]` extra (`sqlalchemy>=2.0`, `alembic>=1.13`, `psycopg[binary]>=3.2`), and pytest configuration (`pythonpath = ["src"]`).
* **`Dockerfile` / `docker-compose.yml`** — Containerizes `control-plane` (port 8000, persistent `/data` volume, Alembic included) and `demo-agent` (`lab-pc-01`), plus an optional `--profile postgres` PostgreSQL 16 service with healthchecks.
* **`alembic.ini` & `alembic/`** — Alembic schema migration harness (`env.py` reads `CP_DATABASE_URL` and `storage_sqlalchemy.metadata`; `versions/0001_initial_schema.py` creates all 6 tables and secondary indexes with reversible `downgrade()`).
* **`README.md` & `AGENTS.md`** — Quickstart, environment variable reference, non-negotiable security invariants, and brand UI palette guidelines.

---

## `src/shared/` — Contracts & Cryptography (Used by Both Server & Agent)
* **`models.py`** — Pydantic v2 schemas and enums shared across the wire:
  * `Verdict`: `ALLOW`, `BLOCK`, `ESCALATE`, `REQUIRE_HUMAN`.
  * `ToolCall` / `Decision`: Input action and structured gate outcome.
  * `PolicyBundle` / `PolicyUpdateRequest` / `SignedPolicyEnvelope`: Policy rules, partial admin edits, and the Ed25519 signature envelope.
  * `HeartbeatRequest` (including `discovered_models`, `discovered_mcp_servers`, and `detected_api_key_envs`) / `HeartbeatResponse`, `KillSwitchRequest`, `ApprovalCreateRequest` / `ApprovalResolveRequest`, `AuditEntry`.
  * `EnrollmentTokenCreateRequest`, `AgentEnrollRequest`, `AgentEnrollResponse`.
* **`security.py`** — Cryptographic primitives:
  * `canonical_policy_bytes()`: Deterministic sorted JSON serialization so signatures never break due to dict key order or whitespace.
  * `generate_ed25519_keypair()`: Generates base64-encoded raw Ed25519 `(private_key_b64, public_key_b64)`.
  * `sign_policy_bundle()` / `verify_policy_bundle()`: Asymmetric signing (server only) and verification (agents only).
  * `compute_audit_hash()`: SHA-256 hash chaining `prev_hash` + canonical audit fields.
  * `generate_secret_token()`, `hash_secret_token()`, `verify_secret_hash()`: High-entropy token generation (`sp_enr_*`, `sp_agt_*`) and constant-time SHA-256 verification.

---

## `src/server/` — Central Control Plane
* **`db.py` (`ControlPlaneDB` & `create_control_plane_db`)** — Zero-config SQLite database layer running in WAL mode (`PRAGMA journal_mode=WAL;`) across 6 tables (`agents`, `policies`, `approvals`, `audit_logs`, `enrollment_tokens`, `agent_keys`) with safe forward column migrations for v0.4.0 DBs. Exports `create_control_plane_db()` routing to SQLAlchemy when `CP_DATABASE_URL` is set.
* **`storage_sqlalchemy.py` (`SQLAlchemyControlPlaneDB`)** — Production SQLAlchemy 2.0 Core backend with full parity across PostgreSQL and SQLite. Auto-normalizes `postgres://` and `postgresql://` to `postgresql+psycopg://`, exports `metadata` for Alembic, and uses `pg_advisory_xact_lock` on PostgreSQL so concurrent audit batch writes remain strictly linear.
* **`realtime.py` (`RealtimeEventHub`)** — Thread-safe pub/sub broker bridging FastAPI routes to bounded async queues for SSE (`format_sse_frame`) and WebSockets. Pushes targeted `kill_switch` / `approval_resolved` events, fleet-wide `policy_updated` broadcasts, and Admin Dashboard live updates.
* **`webhooks.py` (`WebhookNotifier`)** — Non-blocking Slack Block Kit and Microsoft Teams Adaptive Card v1.4 dispatcher triggered via FastAPI `BackgroundTasks` on `PENDING` HITL requests and kill-switch events. Masks raw webhook URLs in status responses.
* **`api.py`** — FastAPI server enforcing constant-time dual-key auth (`hmac.compare_digest`), identity-bound per-agent keys (`403` / WebSocket `1008` on `agent_id` spoofing), and optional `CP_ALLOW_LEGACY_AGENT_KEY=false` production lock-down:
  * Public: `GET /` (dashboard), `GET /v1/policies/public-key`.
  * Enrollment: `POST /v1/agents/enroll` (single-use `sp_enr_*` token → unique `sp_agt_*` key + Ed25519 public key).
  * Agent: `POST /v1/agents/heartbeat`, `GET /v1/policies/latest`, `POST /v1/approvals`, `GET /v1/approvals/{request_id}`, `POST /v1/audit/batch`, `GET /v1/agents/{agent_id}/events` (SSE), `WS /v1/agents/{agent_id}/ws`.
  * Admin: `GET /v1/admin/events` (SSE), `GET /v1/admin/realtime/stats`, `GET /v1/admin/agents`, `POST /v1/admin/agents/{agent_id}/kill-switch`, `POST/GET /v1/admin/enrollment-tokens`, `POST /v1/admin/enrollment-tokens/{token_id}/revoke`, `GET /v1/admin/agent-keys`, `POST /v1/admin/agent-keys/{key_id}/revoke`, `GET/POST /v1/admin/webhooks` & `/test`, `GET/POST /v1/admin/policies`, `GET /v1/admin/approvals`, `POST /v1/approvals/{request_id}/resolve`, `GET /v1/admin/audit`, `/verify`, `/export`.
* **`static/dashboard.html`** — Single-file Admin Web Dashboard in Midnight Navy (`#0F172A`) and Sky Teal (`#0EA5E9`) with live `fetch()` SSE updates (`Live Push: LIVE`), Fleet & Shadow AI columns, Enrollment Token minting & Key Revocation, Webhook badges/test, Live Policy Editor, HITL Approve/Deny queue, and Audit Verify/Export.

---

## `src/agent/` — Local Supervisor Daemon
* **`policy.py` (`DeterministicPolicy`)** — Layer 1 fast gate (`<5 ms`). Checks `blocked_tools`, workspace directory traversal (`..`) for `safe_read_only` tools, regex patterns in `dangerous_shell_patterns`, and `high_risk_tools`.
* **`judge.py` (`LLMJudge`)** — Layer 2 isolated oversight wrapper with zero-dependency `httpx` adapters: `OllamaJudgeClient` (`/api/chat`) and `OpenAICompatibleJudgeClient` (`/chat/completions`), selected via `SHEARPIN_JUDGE_PROVIDER` (`ollama`, `openai_compatible`, or `mock`). Strictly fails closed (`BLOCK`, risk 100) on HTTP errors, timeouts, invalid verdicts, or malformed JSON.
* **`local_store.py` (`LocalStore`)** — Offline-first SQLite buffer (`agent_local.db`) with `policy_cache`, `agent_credentials` (persisted per-agent key & pinned Ed25519 public key), and `audit_outbox`.
* **`discovery.py`** — Expanded Shadow AI probes for Ollama (`:11434`), LM Studio (`:1234`), vLLM (`:8000`/`:8001`), text-generation-webui (`:5000`), local MCP server config names (Cursor, Windsurf, Claude Desktop, Gemini), and populated AI API key env var names (never raw secrets).
* **`daemon.py` (`SupervisorDaemon`)** — Orchestrates auto-enrollment (`enroll()`), outbound-only sub-second SSE push listener (`start_realtime_listener()`), periodic background sync (`start_background_sync()`), Ed25519 signature verification, pending HITL execution callbacks, audit flushing, and `execute()`.
* **`demo_agent.py`** — Runnable end-to-end simulation representing `lab-pc-01` submitting 3 test calls (`read_file`, `run_shell` with `rm -rf /`, and `send_email`).

---

## `tests/` — Verification Suite (34 Passing Tests)
* **`test_policy.py`** — Dynamic blocked tools, safe workspace reads, and path traversal blocking.
* **`test_security.py`** — Ed25519 signing/verification, policy tamper rejection, and SHA-256 audit hash-chain sensitivity.
* **`test_judge.py`** — Ollama & OpenAI-compatible `httpx` adapters, code-fenced JSON, env routing, and 10 fail-closed error/fuzz cases.
* **`test_webhooks.py`** — Slack Block Kit & Teams Adaptive Card formatting, non-blocking outage tolerance, and URL masking.
* **`test_discovery.py`** — All 4 local runtime probes, MCP name-only extraction, and env-var secret hygiene.
* **`test_enrollment_and_api.py`** — Enrollment lifecycle, replay rejection, anti-spoofing (`403`), Admin/Agent isolation, key revocation, and `SupervisorDaemon` auto-enrollment & restart persistence.
* **`test_storage_and_alembic.py`** — Alembic `upgrade head` / `downgrade base` roundtrip, SQLAlchemy backend parity, URL normalization, and SQL tamper detection.
* **`test_realtime.py`** — Sub-second WebSocket & SSE push delivery (`kill_switch`, `policy_updated`, `approval_resolved`), auth & identity binding, and daemon SSE parsing.
