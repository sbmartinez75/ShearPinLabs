# ShearPin Labs Control Plane v3 — System Overview (`v0.6.0`)

## What This Program Does
**ShearPin Labs Control Plane v3** (`shearpin-control-plane` v0.6.0) is a two-part runtime security and governance platform for distributed AI agents running on lab PCs, developer laptops, and on-premises servers.

1. **Central Control Plane (`src/server/`)** — A FastAPI web server backed by zero-config SQLite (WAL mode) or optional production PostgreSQL + Alembic (`CP_DATABASE_URL`) that acts as the single source of truth for:
   - Fleet inventory & expanded Shadow AI discovery (Ollama, LM Studio, vLLM, text-generation-webui, local MCP servers, and AI API key env-var presence)
   - One-time enrollment tokens (`sp_enr_*`) and SHA-256-hashed, identity-bound, revocable per-agent API keys (`sp_agt_*`)
   - Ed25519-signed policy bundles & immutable version history
   - Human-in-the-Loop (HITL) approval queues with non-blocking Slack Block Kit & Microsoft Teams Adaptive Card webhooks
   - Real-time SSE & WebSocket push (`RealtimeEventHub`) for sub-second kill-switches, policy updates, and HITL resolutions
   - Tamper-evident (SHA-256 hash-chained, advisory-locked on PostgreSQL) audit ledger & CSV evidence export

2. **Local Supervisor Agent Daemon (`src/agent/`)** — A lightweight enforcement daemon that runs on each edge machine, intercepts every AI tool call *before* execution, enforces the 3-layer ShearPin execution gate (with zero-dependency `httpx` Ollama / OpenAI-compatible Layer 2 `LLMJudge` adapters), maintains an outbound-only SSE push listener plus periodic heartbeat sync, caches policies and enrolled credentials offline in SQLite (`agent_local.db`), and flushes audit logs back to the Control Plane.

---

## How It All Ties Together (The End-to-End Lifecycle)

```text
[0. One-Time Agent Enrollment (Optional Production Bootstrap)]
   Admin mints sp_enr_* token  ──►  Agent POST /v1/agents/enroll
                               ◄──  Unique sp_agt_* key (SHA-256 hashed in DB) + Ed25519 public key

[1. Real-Time Push (Sub-Second SSE/WS) + Periodic Heartbeat Sync (3–5s)]
   Agent (daemon.py)  ── GET  /v1/agents/{id}/events (SSE)  ──►  RealtimeEventHub (realtime.py)
                      ◄── kill_switch / policy_updated / approval_resolved (sub-second push) ──
   Agent (daemon.py)  ── POST /v1/agents/heartbeat (+ Shadow AI) ──►  Server (api.py -> db / Postgres)
                      ◄── {policy_version, kill_switch} ──
   On policy_version change or policy_updated push:
   Agent              ── GET  /v1/policies/latest ──────────────►  Server signs PolicyBundle (Ed25519)
   Agent verifies signature w/ public key -> saves to local SQLite (local_store.py)

[2. Tool Call Execution Gate (daemon.py -> execute())]
   Worker AI proposes ToolCall(name, args, worker_reason)
     ├── Kill-Switch Active? ──► BLOCK immediately (layer: "kill_switch")
     ├── Layer 1: DeterministicPolicy (policy.py, <5 ms)
     │     ├── In blocked_tools?        ──► BLOCK (risk 100)
     │     ├── Safe read-only in dir?   ──► ALLOW -> Run tool locally
     │     ├── Dangerous shell regex?   ──► BLOCK (risk 100)
     │     └── High-risk / unknown?     ──► ESCALATE to Layer 2
     ├── Layer 2: LLMJudge (judge.py: Ollama / OpenAI-compatible / mock)
     │     └── Returns ALLOW / BLOCK / REQUIRE_HUMAN (strictly fail-closed on errors/bad JSON)
     └── Layer 3: HITL Approval Queue (if REQUIRE_HUMAN or risk >= threshold)
           ├── Agent POSTs /v1/approvals -> Server fires Slack/Teams webhook + Admin SSE
           ├── Admin clicks Approve/Deny in Dashboard (dashboard.html)
           └── Server pushes approval_resolved over SSE -> executes or aborts & runs callback

[3. Tamper-Evident Audit Logging]
   Every decision is buffered offline in Agent SQLite (audit_outbox)
     └── Flush batch via POST /v1/audit/batch
           └── Server chains prev_hash + SHA-256 entry_hash into audit_logs (advisory-locked on Postgres)
                 └── Admin clicks "Verify Ledger Integrity" or "Export CSV"
```
