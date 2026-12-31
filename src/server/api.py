from __future__ import annotations

import asyncio
import csv
import hmac
import io
import os
from collections.abc import AsyncIterator
from pathlib import Path

from fastapi import (
    BackgroundTasks,
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Query,
    Request,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from shared.models import (
    AgentEnrollRequest,
    AgentEnrollResponse,
    ApprovalCreateRequest,
    ApprovalResolveRequest,
    AuditEntry,
    EnrollmentTokenCreateRequest,
    HeartbeatRequest,
    HeartbeatResponse,
    KillSwitchRequest,
    PolicyUpdateRequest,
    SignedPolicyEnvelope,
)
from shared.security import generate_ed25519_keypair, sign_policy_bundle

from .db import EnrollmentError, create_control_plane_db
from .realtime import RealtimeEventHub, format_sse_frame
from .webhooks import WebhookNotifier

AGENT_API_KEY = os.getenv("CP_AGENT_API_KEY", "dev-agent-key-change-me")
ADMIN_API_KEY = os.getenv("CP_ADMIN_API_KEY", "dev-admin-key-change-me")
ALLOW_LEGACY_AGENT_KEY = os.getenv("CP_ALLOW_LEGACY_AGENT_KEY", "true").strip().lower() not in (
    "0",
    "false",
    "no",
)

# Ed25519 keypair: read from env in production, or auto-generate dev pair
_ENV_PRIV = os.getenv("CP_ED25519_PRIVATE_KEY", "")
_ENV_PUB = os.getenv("CP_ED25519_PUBLIC_KEY", "")
if _ENV_PRIV and _ENV_PUB:
    POLICY_PRIVATE_KEY = _ENV_PRIV
    POLICY_PUBLIC_KEY = _ENV_PUB
else:
    POLICY_PRIVATE_KEY, POLICY_PUBLIC_KEY = generate_ed25519_keypair()

DASHBOARD_FILE = Path(__file__).parent / "static" / "dashboard.html"
ASSETS_DIR = Path(__file__).resolve().parents[2] / "assets"

app = FastAPI(title="ShearPin Labs Control Plane v3", version="0.6.0")
if ASSETS_DIR.is_dir():
    app.mount("/assets", StaticFiles(directory=str(ASSETS_DIR)), name="assets")
db = create_control_plane_db()
notifier = WebhookNotifier()
event_hub = RealtimeEventHub()


def _authenticate_agent_token(x_api_key: str) -> tuple[bool, str | None]:
    """Return `(authenticated, bound_agent_id)` for an agent API key."""
    if not x_api_key:
        return False, None

    key_info = db.authenticate_agent_key(x_api_key)
    if key_info is not None:
        return True, str(key_info["agent_id"])

    if ALLOW_LEGACY_AGENT_KEY and hmac.compare_digest(x_api_key, AGENT_API_KEY):
        return True, None

    return False, None


def require_agent_key(x_api_key: str = Header(default="")) -> str | None:
    """Authenticate an edge agent using a per-agent key (preferred) or legacy shared key.

    Returns the bound `agent_id` when authenticated with a per-agent key, or `None`
    when authenticated via the legacy shared `CP_AGENT_API_KEY`.
    """
    ok, bound_agent_id = _authenticate_agent_token(x_api_key)
    if not ok:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing agent API key",
        )
    return bound_agent_id


def require_admin_key(x_api_key: str = Header(default="")) -> None:
    if not hmac.compare_digest(x_api_key, ADMIN_API_KEY):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing admin API key",
        )


def _enforce_agent_binding(bound_agent_id: str | None, claimed_agent_id: str) -> None:
    if bound_agent_id is not None and claimed_agent_id != bound_agent_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"API key is bound to agent '{bound_agent_id}', not '{claimed_agent_id}'",
        )


def _current_agent_state(agent_id: str) -> dict:
    kill_switch = False
    for a in db.list_agents():
        if a["agent_id"] == agent_id:
            kill_switch = bool(a["kill_switch"])
            break
    latest = db.get_latest_policy()
    return {
        "agent_id": agent_id,
        "kill_switch": kill_switch,
        "policy_version": latest.version,
    }


@app.get("/", include_in_schema=False)
def serve_dashboard() -> FileResponse:
    return FileResponse(DASHBOARD_FILE)


@app.get("/favicon.ico", include_in_schema=False)
def serve_favicon() -> FileResponse:
    png_icon = ASSETS_DIR / "favicon-32x32.png"
    if png_icon.is_file():
        return FileResponse(png_icon, media_type="image/png")
    svg_icon = ASSETS_DIR / "favicon.svg"
    if svg_icon.is_file():
        return FileResponse(svg_icon, media_type="image/svg+xml")
    raise HTTPException(status_code=404, detail="Favicon not found")


# Public key endpoint so agents can pin/verify Ed25519 signatures
@app.get("/v1/policies/public-key")
def get_policy_public_key() -> dict:
    return {"algorithm": "Ed25519", "public_key": POLICY_PUBLIC_KEY}


# ---------------------------------------------------------
# Agent Enrollment (One-Time Token -> Per-Agent Unique Key)
# ---------------------------------------------------------
@app.post("/v1/agents/enroll", response_model=AgentEnrollResponse)
def enroll_agent(payload: AgentEnrollRequest) -> AgentEnrollResponse:
    try:
        issued = db.redeem_enrollment_token(payload)
    except EnrollmentError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
        ) from exc
    return AgentEnrollResponse(
        agent_id=issued["agent_id"],
        key_id=issued["key_id"],
        api_key=issued["api_key"],
        key_prefix=issued["key_prefix"],
        policy_public_key=POLICY_PUBLIC_KEY,
    )


# ---------------------------------------------------------
# Real-Time Push Endpoints (SSE & WebSocket)
# ---------------------------------------------------------
@app.get("/v1/agents/{agent_id}/events")
async def agent_sse_events(
    agent_id: str,
    request: Request,
    max_events: int | None = Query(default=None, ge=1, le=1000),
    heartbeat_seconds: float = Query(default=15.0, ge=0.1, le=120.0),
    bound_agent_id: str | None = Depends(require_agent_key),
) -> StreamingResponse:
    """Server-Sent Events stream for sub-second kill-switch, policy, and HITL push."""
    _enforce_agent_binding(bound_agent_id, agent_id)
    sub = event_hub.subscribe_agent(agent_id)

    async def _stream() -> AsyncIterator[str]:
        sent = 0
        try:
            yield format_sse_frame("connected", _current_agent_state(agent_id))
            sent += 1
            if max_events is not None and sent >= max_events:
                return
            while True:
                if await request.is_disconnected():
                    break
                try:
                    msg = await asyncio.wait_for(sub.queue.get(), timeout=heartbeat_seconds)
                    yield format_sse_frame(msg["event"], msg["data"])
                    sent += 1
                    if max_events is not None and sent >= max_events:
                        break
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            event_hub.unsubscribe(sub)

    return StreamingResponse(
        _stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.websocket("/v1/agents/{agent_id}/ws")
async def agent_websocket(websocket: WebSocket, agent_id: str) -> None:
    """Bi-directional WebSocket channel for sub-second kill-switch & policy push."""
    api_key = websocket.headers.get("x-api-key", "")
    ok, bound_agent_id = _authenticate_agent_token(api_key)
    if not ok or (bound_agent_id is not None and bound_agent_id != agent_id):
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    await websocket.accept()
    sub = event_hub.subscribe_agent(agent_id)

    async def _sender() -> None:
        await websocket.send_json(
            {"event": "connected", "data": _current_agent_state(agent_id)}
        )
        while True:
            try:
                msg = await asyncio.wait_for(sub.queue.get(), timeout=20.0)
                await websocket.send_json(msg)
            except asyncio.TimeoutError:
                await websocket.send_json({"event": "ping", "data": {}})

    sender_task = asyncio.create_task(_sender())
    try:
        while True:
            # Keep socket alive and consume optional client pings/acks
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        sender_task.cancel()
        try:
            await sender_task
        except (asyncio.CancelledError, Exception):
            pass
        event_hub.unsubscribe(sub)


@app.get("/v1/admin/events", dependencies=[Depends(require_admin_key)])
async def admin_sse_events(
    request: Request,
    max_events: int | None = Query(default=None, ge=1, le=1000),
    heartbeat_seconds: float = Query(default=15.0, ge=0.1, le=120.0),
) -> StreamingResponse:
    """Server-Sent Events stream for live Admin Dashboard updates."""
    sub = event_hub.subscribe_admin()

    async def _stream() -> AsyncIterator[str]:
        sent = 0
        try:
            yield format_sse_frame("connected", event_hub.stats())
            sent += 1
            if max_events is not None and sent >= max_events:
                return
            while True:
                if await request.is_disconnected():
                    break
                try:
                    msg = await asyncio.wait_for(sub.queue.get(), timeout=heartbeat_seconds)
                    yield format_sse_frame(msg["event"], msg["data"])
                    sent += 1
                    if max_events is not None and sent >= max_events:
                        break
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            event_hub.unsubscribe(sub)

    return StreamingResponse(
        _stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


# ---------------------------------------------------------
# Agent-Facing Endpoints
# ---------------------------------------------------------
@app.post(
    "/v1/agents/heartbeat",
    response_model=HeartbeatResponse,
)
def agent_heartbeat(
    payload: HeartbeatRequest,
    bound_agent_id: str | None = Depends(require_agent_key),
) -> HeartbeatResponse:
    _enforce_agent_binding(bound_agent_id, payload.agent_id)
    res = db.record_heartbeat(payload)
    event_hub.publish_admin("agent_heartbeat", {"agent_id": payload.agent_id})
    return HeartbeatResponse(**res)


@app.get(
    "/v1/policies/latest",
    response_model=SignedPolicyEnvelope,
    dependencies=[Depends(require_agent_key)],
)
def get_latest_policy() -> SignedPolicyEnvelope:
    bundle = db.get_latest_policy()
    signature = sign_policy_bundle(bundle, POLICY_PRIVATE_KEY)
    return SignedPolicyEnvelope(bundle=bundle, signature=signature, algorithm="Ed25519")


@app.post("/v1/approvals")
def create_approval(
    payload: ApprovalCreateRequest,
    background_tasks: BackgroundTasks,
    bound_agent_id: str | None = Depends(require_agent_key),
) -> dict:
    _enforce_agent_binding(bound_agent_id, payload.agent_id)
    created = db.create_approval(payload)
    event_hub.publish_admin(
        "approval_created",
        {
            "request_id": created["request_id"],
            "agent_id": payload.agent_id,
            "tool_name": payload.call.name,
            "risk_score": payload.risk_score,
        },
    )
    background_tasks.add_task(
        notifier.notify_approval_pending,
        {
            "request_id": created["request_id"],
            "agent_id": payload.agent_id,
            "user_goal": payload.user_goal,
            "tool_name": payload.call.name,
            "args": payload.call.args,
            "risk_score": payload.risk_score,
            "reason": payload.reason,
        },
    )
    return created


@app.get("/v1/approvals/{request_id}")
def get_approval(
    request_id: str,
    bound_agent_id: str | None = Depends(require_agent_key),
) -> dict:
    row = db.get_approval(request_id)
    if not row:
        raise HTTPException(status_code=404, detail="Approval request not found")
    _enforce_agent_binding(bound_agent_id, row["agent_id"])
    return row


@app.post("/v1/audit/batch")
def ingest_audit_batch(
    entries: list[AuditEntry],
    bound_agent_id: str | None = Depends(require_agent_key),
) -> dict:
    if bound_agent_id is not None:
        for entry in entries:
            _enforce_agent_binding(bound_agent_id, entry.agent_id)
    count = db.insert_audit_batch(entries)
    if count:
        event_hub.publish_admin("audit_ingested", {"count": count})
    return {"ingested": count}


# ---------------------------------------------------------
# Admin-Facing Endpoints
# ---------------------------------------------------------
@app.get("/v1/admin/realtime/stats", dependencies=[Depends(require_admin_key)])
def admin_realtime_stats() -> dict:
    return event_hub.stats()


@app.get("/v1/admin/agents", dependencies=[Depends(require_admin_key)])
def admin_list_agents() -> list[dict]:
    return db.list_agents()


@app.post(
    "/v1/admin/agents/{agent_id}/kill-switch",
    dependencies=[Depends(require_admin_key)],
)
def admin_toggle_kill_switch(
    agent_id: str,
    payload: KillSwitchRequest,
    background_tasks: BackgroundTasks,
) -> dict:
    row = db.set_kill_switch(agent_id, enabled=payload.enabled)
    if not row:
        raise HTTPException(status_code=404, detail="Agent not found")
    event_hub.publish_to_agent(
        agent_id,
        "kill_switch",
        {"agent_id": agent_id, "enabled": payload.enabled},
    )
    background_tasks.add_task(
        notifier.notify_kill_switch,
        agent_id,
        payload.enabled,
        row.get("hostname", ""),
    )
    return row


@app.post("/v1/admin/enrollment-tokens", dependencies=[Depends(require_admin_key)])
def admin_create_enrollment_token(payload: EnrollmentTokenCreateRequest) -> dict:
    return db.create_enrollment_token(
        agent_id=payload.agent_id,
        expires_in_hours=payload.expires_in_hours,
        created_by=payload.created_by,
    )


@app.get("/v1/admin/enrollment-tokens", dependencies=[Depends(require_admin_key)])
def admin_list_enrollment_tokens(limit: int = 50) -> list[dict]:
    return db.list_enrollment_tokens(limit=limit)


@app.post(
    "/v1/admin/enrollment-tokens/{token_id}/revoke",
    dependencies=[Depends(require_admin_key)],
)
def admin_revoke_enrollment_token(token_id: str) -> dict:
    row = db.revoke_enrollment_token(token_id)
    if not row:
        raise HTTPException(status_code=404, detail="Enrollment token not found")
    return row


@app.get("/v1/admin/agent-keys", dependencies=[Depends(require_admin_key)])
def admin_list_agent_keys(limit: int = 100) -> list[dict]:
    return db.list_agent_keys(limit=limit)


@app.post(
    "/v1/admin/agent-keys/{key_id}/revoke",
    dependencies=[Depends(require_admin_key)],
)
def admin_revoke_agent_key(key_id: str) -> dict:
    row = db.revoke_agent_key(key_id)
    if not row:
        raise HTTPException(status_code=404, detail="Agent key not found")
    return row


@app.get("/v1/admin/webhooks", dependencies=[Depends(require_admin_key)])
def admin_webhook_status() -> dict:
    return notifier.status()


@app.post("/v1/admin/webhooks/test", dependencies=[Depends(require_admin_key)])
def admin_webhook_test() -> dict:
    return {"results": notifier.send_test_alert(), "status": notifier.status()}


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
    event_hub.publish_broadcast("policy_updated", {"version": bundle.version})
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
    event_hub.publish_to_agent(
        row["agent_id"],
        "approval_resolved",
        {
            "request_id": request_id,
            "agent_id": row["agent_id"],
            "status": row["status"],
        },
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
