# AGENTS.md — ShearPin Labs Control Plane v2 (`v0.4.0`)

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
- `src/shared/models.py` — Pydantic v2 schemas (`Verdict`, `ToolCall`, `Decision`, `PolicyBundle`, `SignedPolicyEnvelope`, `AuditEntry`, etc.).
- `src/shared/security.py` — `canonical_policy_bytes`, `generate_ed25519_keypair`, `sign_policy_bundle`, `verify_policy_bundle`, `compute_audit_hash`.
- `src/server/db.py` — `ControlPlaneDB` (SQLite WAL, `agents`, `policies`, `approvals`, `audit_logs`, hash-chain verification).
- `src/server/api.py` — FastAPI routes, dual-key auth, Ed25519 key loading, CSV export stream.
- `src/server/static/dashboard.html` — Single-file Admin Web Dashboard.
- `src/agent/policy.py` — Layer 1 `DeterministicPolicy` (<5 ms, path traversal protection, shell regexes).
- `src/agent/judge.py` — Layer 2 `LLMJudge` (currently uses `_mock_llm_client`).
- `src/agent/local_store.py` — Offline SQLite `policy_cache` and `audit_outbox`.
- `src/agent/discovery.py` — Best-effort local probes for Ollama (`11434`) and LM Studio (`1234`).
- `src/agent/daemon.py` — `SupervisorDaemon` (background sync thread, HITL polling, audit flushing, `execute()`).
- `src/agent/demo_agent.py` — Runnable `lab-pc-01` demo script.
- `tests/test_policy.py` & `tests/test_security.py` — Unit tests for deterministic gate and cryptography.

## 6. v3 Upgrade Roadmap (Feature Branch Targets)
Recommended next iterations to build on separate feature branches:
1. **Real `LLMJudge` Integration** (`feat/v3-llm-judge`): Wire `src/agent/judge.py` to a live provider SDK or local Ollama endpoint with strict structured JSON output.
2. **Slack / Microsoft Teams Webhook Alerts** (`feat/v3-hitl-webhooks`): Notify reviewers on `PENDING` HITL approvals and kill-switch activations.
3. **Expanded Shadow AI Discovery** (`feat/v3-shadow-discovery`): Detect vLLM, text-generation-webui, local MCP servers, and env-var API key *presence* (never raw secrets).
4. **Per-Agent Unique API Keys** (`feat/v3-agent-keys`): Replace the shared `CP_AGENT_API_KEY` with per-machine revocable keys via enrollment tokens.
5. **PostgreSQL + Alembic & SSE/WebSockets**: Optional production database backend and sub-second kill-switch push.