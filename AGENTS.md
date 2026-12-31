# AGENTS.md — ShearPin Labs Control Plane (`v0.6.0`)

This file provides repository context, architectural invariants, and coding conventions for AI coding agents working on **ShearPin Labs Control Plane v2** inside Google Antigravity IDE or other editors.

## 1. Project Overview
**ShearPin Labs** is a dual-component runtime security and governance control plane for distributed AI agents running on laptops, lab PCs, and on-premises servers.

- **Central Control Plane (`src/server/`)**: FastAPI REST server + SQLite (WAL mode) + single-file Admin Web Dashboard (`static/dashboard.html`). Holds the Ed25519 private signing key, fleet registry, HITL approval queue, kill-switches, and tamper-evident audit ledger.
- **Local Supervisor Agent Daemon (`src/agent/`)**: Outbound-only HTTPS enforcement daemon that intercepts AI tool calls *before* execution, runs the 3-layer ShearPin execution gate, caches policies offline in SQLite (`agent_local.db`), and flushes audit logs back to the Control Plane.
- **Shared Layer (`src/shared/`)**: Pydantic v2 wire contracts (`models.py`) and cryptographic primitives (`security.py`) imported by both server and agent.

## 2. Environment & Verification Commands
- **Target Runtime**: Python `3.14.3` inside a local `.venv` (project requires `>=3.10`).
- **Setup (Windows PowerShell)**:
  ```powershell
  py -3.14 -m venv .venv
  .venv\Scripts\activate
  python -m pip install --upgrade pip
  pip install --only-binary :all: cffi cryptography
  pip install -e ".[dev]"
  ```
- **Test Suite (MUST pass after changes)**:
  ```powershell
  pytest
  ```
- **Local Two-Terminal Verification**:
  - Terminal 1 (Server): `uvicorn server.api:app --reload --port 8000`
  - Terminal 2 (Agent): `python -m agent.demo_agent`
  - Dashboard: `http://127.0.0.1:8000/` (dev admin key: `dev-admin-key-change-me`)

## 3. Non-Negotiable Security & Architectural Invariants
When modifying or extending this repository, **always preserve** these invariants:
1. **Asymmetric Ed25519 Policy Signing**: Only the Control Plane holds `CP_ED25519_PRIVATE_KEY` to sign canonical policy JSON (`sort_keys=True, separators=(",", ":")`). Agents verify read-only using the public key and must reject invalid signatures without overwriting their cached policy.
2. **SHA-256 Hash-Chained Audit Ledger**: Every row inserted into `audit_logs` must chain `prev_hash` to the previous row's `entry_hash` starting from `GENESIS_HASH = "0" * 64`. `GET /v1/admin/audit/verify` must remain accurate.
3. **Fail-Closed Layer 2 Oversight (`src/agent/judge.py`)**: If `LLMJudge` receives malformed JSON, an invalid verdict, or raises a parsing error, it must fail closed (`Verdict.BLOCK`, `risk_score=100`).
4. **Pre-Gate Kill-Switch Enforcement**: If `kill_switch` is `True`, `SupervisorDaemon.execute()` and `poll_pending_approvals()` must immediately block execution—even for previously approved HITL requests.
5. **Dual-Key API Isolation**: Maintain constant-time `hmac.compare_digest()` checks separating `CP_AGENT_API_KEY` (agent endpoints) from `CP_ADMIN_API_KEY` (admin/dashboard endpoints).
6. **Offline-First Edge Resilience**: Keep `agent_local.db` (`policy_cache` and `audit_outbox`) functional so the agent continues enforcing its last verified policy and buffering audit logs during network outages.
7. **Secret Hygiene**: Never commit `.env`, `*.db`, `*.db-wal`, `*.db-shm`, `.venv/`, or IDE-specific folders (`.vscode/`, `.cursor/`, `.antigravity/`).

## 4. Brand & Dashboard UI Guidelines
When updating `src/server/static/dashboard.html` or adding frontend components, match the official ShearPin Labs palette:
- Midnight Navy (background): `#0F172A`
- Slate Surface (cards): `#1E293B`
- Sky Teal (primary accent): `#0EA5E9`
- Signal Emerald (`ALLOW` / active): `#10B981`
- Amber Alert (`PENDING HITL` / warning): `#F59E0B`
- Coral Block (`BLOCK` / kill-switch): `#EF4444`

## 5. Key Repository Files
- `src/shared/models.py` — Pydantic v2 schemas (`Verdict`, `ToolCall`, `Decision`, `PolicyBundle`, `SignedPolicyEnvelope`, `AuditEntry`, enrollment & Shadow AI heartbeat models).
- `src/shared/security.py` — `canonical_policy_bytes`, `generate_ed25519_keypair`, `sign_policy_bundle`, `verify_policy_bundle`, `compute_audit_hash`, secret token generation & constant-time SHA-256 verification.
- `src/server/db.py` — `ControlPlaneDB` (SQLite WAL) & `create_control_plane_db()` factory (`CP_DATABASE_URL`).
- `src/server/storage_sqlalchemy.py` — Production SQLAlchemy 2.0 backend supporting PostgreSQL (with advisory-locked hash chains) & SQLite; exports `metadata` for Alembic.
- `alembic.ini` & `alembic/` — Alembic schema migrations (`0001_initial_schema`).
- `src/server/realtime.py` — `RealtimeEventHub` thread-safe pub/sub broker for SSE and WebSockets.
- `src/server/webhooks.py` — `WebhookNotifier` (Slack Block Kit and Microsoft Teams Adaptive Card delivery).
- `src/server/api.py` — FastAPI routes, dual-key & identity-bound per-agent auth, enrollment endpoints, SSE/WebSocket push streams, webhook triggers, Ed25519 key loading, CSV export stream.
- `src/server/static/dashboard.html` — Single-file Admin Web Dashboard (Live SSE updates, Fleet & Shadow AI, Enrollment & Per-Agent Keys, Live Policy Editor, HITL queue, Audit Ledger).
- `src/agent/policy.py` — Layer 1 `DeterministicPolicy` (<5 ms, path traversal protection, shell regexes).
- `src/agent/judge.py` — Layer 2 `LLMJudge` with zero-dependency `httpx` Ollama & OpenAI-compatible adapters and fail-closed validation.
- `src/agent/local_store.py` — Offline SQLite `policy_cache`, `agent_credentials`, and `audit_outbox`.
- `src/agent/discovery.py` — Best-effort Shadow AI probes for Ollama, LM Studio, vLLM, text-generation-webui, local MCP servers, and AI API key env-var presence.
- `src/agent/daemon.py` — `SupervisorDaemon` (auto-enrollment, background sync + sub-second SSE push listener, HITL polling, audit flushing, `execute()`).
- `src/agent/demo_agent.py` — Runnable `lab-pc-01` demo script.
- `tests/` — Unit and integration tests (`test_policy.py`, `test_security.py`, `test_judge.py`, `test_webhooks.py`, `test_discovery.py`, `test_enrollment_and_api.py`, `test_storage_and_alembic.py`, `test_realtime.py`).

## 6. v3 Upgrade Roadmap (Feature Branch Targets)
1. [x] **Real `LLMJudge` Integration**: Zero-dependency `httpx` adapters for Ollama and OpenAI-compatible endpoints with strict fail-closed JSON validation.
2. [x] **Slack / Microsoft Teams Webhook Alerts**: Non-blocking Block Kit / Adaptive Card alerts on `PENDING` HITL approvals and kill-switch events.
3. [x] **Expanded Shadow AI Discovery**: Probes for Ollama, LM Studio, vLLM, text-generation-webui, local MCP configs, and AI API key env-var presence (never raw secrets).
4. [x] **Per-Agent Unique API Keys**: One-time enrollment tokens minting SHA-256-hashed, revocable, identity-bound per-machine keys.
5. [x] **PostgreSQL + Alembic & SSE/WebSockets**: Optional SQLAlchemy/PostgreSQL backend with Alembic migrations and sub-second SSE/WebSocket kill-switch & policy push.

## 7. v4 Scaling & Enterprise Upgrade Roadmap
Planned next-generation milestones for multi-replica horizontal scale, drop-in interception, and enterprise governance:

### Scaling Foundations
1. [ ] **Redis-Backed Distributed `RealtimeEventHub`** (`feat/v4-redis-pubsub`): Replace single-process in-memory queues with Redis Pub/Sub (or Postgres `LISTEN/NOTIFY`) so kill-switches and policy pushes fan out across multiple API replicas behind a load balancer.
2. [ ] **Per-Tenant / Per-Agent Audit Chains & Partitioning** (`feat/v4-audit-scale`): Replace the single global PostgreSQL advisory lock with per-tenant hash chains, monthly `audit_logs` partitioning, PgBouncer pooling, and immutable WORM archival (S3 Object Lock / GCS).
3. [ ] **Async Storage & Durable Alert Queue** (`feat/v4-async-queue`): Migrate to async SQLAlchemy (`asyncpg`) and durable webhook delivery (retries + dead-letter queue), plus agent heartbeat jitter and delta Shadow AI reporting.

### Product & Security Upgrades
4. [ ] **Transparent MCP Security Proxy** (`feat/v4-mcp-proxy`): Local stdio/HTTP proxy intercepting MCP server calls from Cursor, Claude Desktop, Windsurf, and Antigravity through ShearPin Layers 1–3 with zero app rewrites.
5. [ ] **Tag-Scoped Policies, Dry-Run Mode & Rollback** (`feat/v4-scoped-policies`): Assign signed policy bundles by machine tag/group (`dev-laptop`, `lab-gpu`, `prod-server`), support shadow `AUDIT_ONLY` policy evaluation, and add one-click version rollback.
6. [ ] **Interactive Two-Way Slack/Teams Approvals & TTL Expiry** (`feat/v4-interactive-hitl`): Signed interactive Approve/Deny buttons inside Slack/Teams logging reviewer identity, plus fail-closed auto-expiry on stale `PENDING` requests.
7. [ ] **PII / Secret Redaction Before Audit Hashing** (`feat/v4-audit-redaction`): Scrub tokens, API keys, and sensitive PII from `ToolCall.args` prior to hashing and persisting in `audit_logs`.
8. [ ] **Multi-Tenancy, RBAC & Enterprise SSO (OIDC/SAML)** (`feat/v4-rbac-sso`): Replace single `CP_ADMIN_API_KEY` with org isolation, scoped roles (`Viewer`, `Approver`, `PolicyAdmin`, `SuperAdmin`), and IdP login (Okta / Entra ID / Google Workspace).
9. [ ] **KMS/HSM Ed25519 Key Rotation** (`feat/v4-kms-key-rotation`): Move policy signing keys to AWS KMS / GCP Cloud KMS / Vault with `kid`-tagged `SignedPolicyEnvelope` payloads for zero-downtime rotation.
10. [ ] **Framework Middleware & OS Sandboxing** (`feat/v4-sdk-adapters`): Drop-in adapters for OpenAI Agents SDK, Claude Agent SDK, LangGraph, and CrewAI, plus optional container/OS sandboxing for `run_shell`.
11. [ ] **SIEM Streaming, OpenTelemetry & Dashboard SPA** (`feat/v4-siem-otel-spa`): Prometheus `/metrics`, OpenTelemetry traces, Splunk/Datadog/Sentinel/Elastic audit streaming, signed SOC 2/ISO 27001 evidence bundles, and a typed React/Next.js dashboard.