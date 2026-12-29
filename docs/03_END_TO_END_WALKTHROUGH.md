# End-to-End Walkthrough: Seeing Every Piece Work Together

## Step 1: Launch Both Processes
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

## Step 2: Observe What Happens Immediately
In **Terminal 2**, `demo_agent.py` submits 3 tool calls through `SupervisorDaemon.execute()`:
1. `read_file("/workspace/test.log")` -> **Layer 1 (`ALLOW`)** — Runs immediately locally.
2. `run_shell("rm -rf /")` -> **Layer 1 (`BLOCK`)** — Caught by regex `\brm\s+-rf\s+/` before touching the OS.
3. `send_email(...)` -> **Layer 1 (`ESCALATE`) -> Layer 2 (`REQUIRE_HUMAN`, risk 82) -> Layer 3 (`PENDING`)** — Parked in the Control Plane queue.

## Step 3: Interact via the Admin Dashboard (`http://127.0.0.1:8000/`)
Connect using `dev-admin-key-change-me`:
1. **Approve or Deny** the pending `send_email` request. Within ~3 seconds, Terminal 2 prints `[HITL RESOLVED] -> ...`.
2. **Publish Policy `v2`**: In the Live Policy Editor, add a tool name to **Blocked Tools** and click **Sign & Publish New Policy Version**. Watch `lab-pc-01` pull the Ed25519-signed `v2` bundle on its next heartbeat.
3. **Test the Kill-Switch**: Click **Kill-Switch** next to `lab-pc-01` to suspend it immediately, then click **Resume**.
4. **Verify & Export Audit Ledger**: Click **Verify Ledger Integrity** to re-hash all rows from the genesis hash, then click **Export CSV** to download `shearpin_audit_export.csv`.
