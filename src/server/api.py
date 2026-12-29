from __future__ import annotations

import csv
import hmac
import io
import os
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, status
from fastapi.responses import FileResponse, StreamingResponse

from shared.models import (
    ApprovalCreateRequest,
    ApprovalResolveRequest,
    AuditEntry,
    HeartbeatRequest,
    HeartbeatResponse,
    KillSwitchRequest,
    PolicyUpdateRequest,
    SignedPolicyEnvelope,
)
from shared.security import generate_ed25519_keypair, sign_policy_bundle

from .db import ControlPlaneDB

AGENT_API_KEY = os.getenv("CP_AGENT_API_KEY", "dev-agent-key-change-me")
ADMIN_API_KEY = os.getenv("CP_ADMIN_API_KEY", "dev-admin-key-change-me")

# Ed25519 keypair: read from env in production, or auto-generate dev pair
_ENV_PRIV = os.getenv("CP_ED25519_PRIVATE_KEY", "")
_ENV_PUB = os.getenv("CP_ED25519_PUBLIC_KEY", "")
if _ENV_PRIV and _ENV_PUB:
    POLICY_PRIVATE_KEY = _ENV_PRIV
    POLICY_PUBLIC_KEY = _ENV_PUB
else:
    POLICY_PRIVATE_KEY, POLICY_PUBLIC_KEY = generate_ed25519_keypair()

DASHBOARD_FILE = Path(__file__).parent / "static" / "dashboard.html"

app = FastAPI(title="ShearPin Labs Control Plane v2", version="0.4.0")
db = ControlPlaneDB()


def require_agent_key(x_api_key: str = Header(default="")) -> None:
    if not hmac.compare_digest(x_api_key, AGENT_API_KEY):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing agent API key",
        )


def require_admin_key(x_api_key: str = Header(default="")) -> None:
    if not hmac.compare_digest(x_api_key, ADMIN_API_KEY):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing admin API key",
        )


@app.get("/", include_in_schema=False)
def serve_dashboard() -> FileResponse:
    return FileResponse(DASHBOARD_FILE)


# Public key endpoint so agents can pin/verify Ed25519 signatures
@app.get("/v1/policies/public-key")
def get_policy_public_key() -> dict:
    return {"algorithm": "Ed25519", "public_key": POLICY_PUBLIC_KEY}


# ---------------------------------------------------------
# Agent-Facing Endpoints
# ---------------------------------------------------------
@app.post(
    "/v1/agents/heartbeat",
    response_model=HeartbeatResponse,
    dependencies=[Depends(require_agent_key)],
)
def agent_heartbeat(payload: HeartbeatRequest) -> HeartbeatResponse:
    return HeartbeatResponse(**db.record_heartbeat(payload))


@app.get(
    "/v1/policies/latest",
    response_model=SignedPolicyEnvelope,
    dependencies=[Depends(require_agent_key)],
)
def get_latest_policy() -> SignedPolicyEnvelope:
    bundle = db.get_latest_policy()
    signature = sign_policy_bundle(bundle, POLICY_PRIVATE_KEY)
    return SignedPolicyEnvelope(bundle=bundle, signature=signature, algorithm="Ed25519")


@app.post("/v1/approvals", dependencies=[Depends(require_agent_key)])
def create_approval(payload: ApprovalCreateRequest) -> dict:
    return db.create_approval(payload)


@app.get("/v1/approvals/{request_id}", dependencies=[Depends(require_agent_key)])
def get_approval(request_id: str) -> dict:
    row = db.get_approval(request_id)
    if not row:
        raise HTTPException(status_code=404, detail="Approval request not found")
    return row


@app.post("/v1/audit/batch", dependencies=[Depends(require_agent_key)])
def ingest_audit_batch(entries: list[AuditEntry]) -> dict:
    count = db.insert_audit_batch(entries)
    return {"ingested": count}


# ---------------------------------------------------------
# Admin-Facing Endpoints
# ---------------------------------------------------------
@app.get("/v1/admin/agents", dependencies=[Depends(require_admin_key)])
def admin_list_agents() -> list[dict]:
    return db.list_agents()


@app.post(
    "/v1/admin/agents/{agent_id}/kill-switch",
    dependencies=[Depends(require_admin_key)],
)
def admin_toggle_kill_switch(agent_id: str, payload: KillSwitchRequest) -> dict:
    row = db.set_kill_switch(agent_id, enabled=payload.enabled)
    if not row:
        raise HTTPException(status_code=404, detail="Agent not found")
    return row


@app.get("/v1/admin/policies", dependencies=[Depends(require_admin_key)])
def admin_get_policies() -> dict:
    return {
        "latest": db.get_latest_policy().model_dump(),
        "history": db.list_policy_history(limit=10),
    }


@app.post("/v1/admin/policies", dependencies=[Depends(require_admin_key)])
def admin_publish_policy(payload: PolicyUpdateRequest) -> dict:
    bundle = db.publish_new_policy(payload)
    signature = sign_policy_bundle(bundle, POLICY_PRIVATE_KEY)
    return {
        "bundle": bundle.model_dump(),
        "signature": signature,
        "algorithm": "Ed25519",
    }


@app.get("/v1/admin/approvals", dependencies=[Depends(require_admin_key)])
def admin_list_approvals(status: str | None = None) -> list[dict]:
    return db.list_approvals(status=status)


@app.post(
    "/v1/approvals/{request_id}/resolve",
    dependencies=[Depends(require_admin_key)],
)
def resolve_approval(request_id: str, payload: ApprovalResolveRequest) -> dict:
    row = db.resolve_approval(
        request_id, approved=payload.approved, reviewer_note=payload.reviewer_note
    )
    if not row:
        raise HTTPException(
            status_code=404, detail="Pending approval request not found"
        )
    return row


@app.get("/v1/admin/audit", dependencies=[Depends(require_admin_key)])
def admin_list_audit(limit: int = 50) -> list[dict]:
    return db.list_audit_logs(limit=limit)


@app.get("/v1/admin/audit/verify", dependencies=[Depends(require_admin_key)])
def admin_verify_audit() -> dict:
    return db.verify_audit_chain()


@app.get("/v1/admin/audit/export", dependencies=[Depends(require_admin_key)])
def admin_export_audit_csv(limit: int = 1000) -> StreamingResponse:
    rows = db.list_audit_logs(limit=limit)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "id", "timestamp", "agent_id", "request_id", "tool_name",
        "layer", "verdict", "risk_score", "reason", "prev_hash", "entry_hash"
    ])
    for r in rows:
        writer.writerow([
            r.get("id"), r.get("timestamp"), r.get("agent_id"),
            r.get("request_id") or "", r.get("tool_name"), r.get("layer"),
            r.get("verdict"), r.get("risk_score"), r.get("reason"),
            r.get("prev_hash"), r.get("entry_hash"),
        ])
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=shearpin_audit_export.csv"},
    )
