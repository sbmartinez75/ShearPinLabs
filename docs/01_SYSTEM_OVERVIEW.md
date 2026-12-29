# ShearPin Labs Control Plane v2 — System Overview

## What This Program Does
**ShearPin Labs Control Plane v2** (`shearpin-control-plane` v0.4.0) is a two-part runtime security and oversight system for distributed AI agents running on lab PCs, developer laptops, and on-prem servers.

1. **Central Control Plane (`src/server/`)** — A FastAPI web server backed by SQLite (WAL mode) that acts as the single source of truth for:
   - Fleet inventory & discovered local AI models
   - Ed25519-signed policy bundles & version history
   - Human-in-the-Loop (HITL) approval queues
   - Remote per-machine kill-switches
   - Tamper-evident (SHA-256 hash-chained) audit ledger & CSV export

2. **Local Supervisor Agent Daemon (`src/agent/`)** — A lightweight enforcement daemon that runs on each edge machine, intercepts every AI tool call *before* it executes, enforces the 3-layer ShearPin execution gate, and syncs outbound-only over HTTPS with the Control Plane.

---

## How It All Ties Together (The End-to-End Lifecycle)

```text
[1. Background Sync Loop (every 3–5s)]
   Agent (daemon.py)  ── POST /v1/agents/heartbeat ──►  Server (api.py -> db.py)
                      ◄── {policy_version, kill_switch} ──
   If policy_version changed:
   Agent              ── GET /v1/policies/latest ────►  Server signs PolicyBundle w/ Ed25519 Private Key
   Agent verifies signature w/ Public Key -> saves to local SQLite (local_store.py)

[2. Tool Call Execution Gate (daemon.py -> execute())]
   Worker AI proposes ToolCall(name, args, worker_reason)
     ├── Kill-Switch Active? ──► BLOCK immediately (layer: "kill_switch")
     ├── Layer 1: DeterministicPolicy (policy.py, <5 ms)
     │     ├── In blocked_tools?        ──► BLOCK
     │     ├── Safe read-only in dir?   ──► ALLOW -> Run tool locally
     │     ├── Dangerous shell regex?   ──► BLOCK
     │     └── High-risk / unknown?     ──► ESCALATE to Layer 2
     ├── Layer 2: LLMJudge (judge.py, ambiguous actions only)
     │     └── Returns ALLOW / BLOCK / REQUIRE_HUMAN (fail-closed on bad JSON)
     └── Layer 3: HITL Approval Queue (if REQUIRE_HUMAN or risk >= threshold)
           ├── Agent POSTs to /v1/approvals -> parks call in _pending_calls
           ├── Admin clicks Approve/Deny in Dashboard (dashboard.html)
           └── Next sync polls GET /v1/approvals/{id} -> executes or aborts & runs callback

[3. Tamper-Evident Audit Logging]
   Every decision is buffered offline in Agent SQLite (audit_outbox)
     └── Flush batch via POST /v1/audit/batch
           └── Server chains prev_hash + SHA-256 entry_hash into audit_logs
                 └── Admin can click "Verify Ledger Integrity" or "Export CSV"
```
