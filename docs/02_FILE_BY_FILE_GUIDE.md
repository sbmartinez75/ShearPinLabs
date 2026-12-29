# ShearPin Labs Control Plane v2 — File-by-File Guide

## Root & Packaging
* **`pyproject.toml`** — Defines package metadata (`shearpin-control-plane` v0.4.0), dependencies (`fastapi`, `uvicorn`, `httpx`, `pydantic`, `cryptography`), and pytest configuration (`pythonpath = ["src"]`).
* **`Dockerfile` / `docker-compose.yml`** — Containerizes both `control-plane` (port 8000, persistent `/data` volume) and `demo-agent` (`lab-pc-01`).
* **`README.md`** — Quickstart commands for Docker Compose and local VS Code / PyCharm execution.

---

## `src/shared/` — Contracts & Cryptography (Used by Both Server & Agent)
* **`models.py`** — Pydantic schemas and enums shared across the wire:
  * `Verdict`: `ALLOW`, `BLOCK`, `ESCALATE`, `REQUIRE_HUMAN`.
  * `ToolCall` / `Decision`: Input action and structured gate outcome.
  * `PolicyBundle` / `PolicyUpdateRequest` / `SignedPolicyEnvelope`: Policy rules, partial admin edits, and the Ed25519 signature envelope.
  * `HeartbeatRequest` / `HeartbeatResponse`, `ApprovalCreateRequest` / `ApprovalResolveRequest`, `AuditEntry`.
* **`security.py`** — Cryptographic primitives:
  * `canonical_policy_bytes()`: Deterministic sorted JSON serialization so signatures never break due to dict key order or whitespace.
  * `generate_ed25519_keypair()`: Generates base64-encoded raw Ed25519 `(private_key_b64, public_key_b64)`.
  * `sign_policy_bundle()` / `verify_policy_bundle()`: Asymmetric signing (server only) and verification (agents only).
  * `compute_audit_hash()`: SHA-256 hash chaining `prev_hash` + canonical audit fields.

---

## `src/server/` — Central Control Plane
* **`db.py` (`ControlPlaneDB`)** — SQLite database layer running in WAL mode (`PRAGMA journal_mode=WAL;`) for concurrent reads/writes.
  * Tables: `agents`, `policies`, `approvals`, `audit_logs` (with `prev_hash` & `entry_hash`).
  * Seeds Policy `v1` automatically if the `policies` table is empty.
  * `publish_new_policy()`: Clones the latest policy, applies admin overrides, increments `version`, and stores it.
  * `insert_audit_batch()`: Links every incoming audit entry to the previous row's `entry_hash` starting from `GENESIS_HASH` (`"0" * 64`).
  * `verify_audit_chain()`: Re-computes every hash from row 1 to the head and reports any tampering.
* **`api.py`** — FastAPI REST server separating authentication into two key tiers (`require_agent_key` and `require_admin_key` using constant-time `hmac.compare_digest`):
  * Public: `GET /` (serves dashboard), `GET /v1/policies/public-key` (Ed25519 public key).
  * Agent: `POST /v1/agents/heartbeat`, `GET /v1/policies/latest`, `POST /v1/approvals`, `GET /v1/approvals/{request_id}`, `POST /v1/audit/batch`.
  * Admin: `GET /v1/admin/agents`, `POST /v1/admin/agents/{agent_id}/kill-switch`, `GET/POST /v1/admin/policies`, `GET /v1/admin/approvals`, `POST /v1/approvals/{request_id}/resolve`, `GET /v1/admin/audit`, `GET /v1/admin/audit/verify`, `GET /v1/admin/audit/export` (CSV stream).
* **`static/dashboard.html`** — Single-file admin UI styled in Midnight Navy (`#0f172a`) and Sky Teal (`#0ea5e9`). Provides fleet table, Live Policy Editor, HITL Approve/Deny queue, audit integrity check, and CSV download.

---

## `src/agent/` — Local Supervisor Daemon
* **`policy.py` (`DeterministicPolicy`)** — Layer 1 fast gate. Checks `blocked_tools`, workspace directory traversal (`..`) for `safe_read_only` tools, regex patterns in `dangerous_shell_patterns`, and `high_risk_tools`.
* **`judge.py` (`LLMJudge`)** — Layer 2 oversight wrapper. Formats an isolated prompt demanding strict JSON output (`verdict`, `risk_score`, `reason`). Fails closed (`BLOCK`, risk 100) if the response is malformed. Uses `_mock_llm_client` by default until wired to a live SDK.
* **`local_store.py` (`LocalStore`)** — Offline-first SQLite buffer (`agent_local.db`) with `policy_cache` and `audit_outbox`. Ensures policies persist across restarts and audit logs are never lost when offline.
* **`discovery.py`** — Best-effort local probe of Ollama (`127.0.0.1:11434/api/tags`) and LM Studio (`127.0.0.1:1234/v1/models`).
* **`daemon.py` (`SupervisorDaemon`)** — Orchestrates everything: background sync thread (`start_background_sync`), Ed25519 signature verification, pending HITL polling (`poll_pending_approvals`), audit flushing (`flush_audit_logs`), and `execute()`.
* **`demo_agent.py`** — Runnable end-to-end simulation representing `lab-pc-01` submitting 3 test calls (`read_file`, `run_shell` with `rm -rf /`, and `send_email`).

---

## `tests/` — Verification Suite
* **`test_policy.py`** — Verifies dynamic blocked tools, safe workspace reads, and path traversal blocking.
* **`test_security.py`** — Verifies Ed25519 signing/verification, policy tamper rejection, and SHA-256 audit hash-chain sensitivity.
