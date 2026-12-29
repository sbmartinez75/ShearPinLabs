from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import server.api as api_module
from agent.daemon import SupervisorDaemon
from server.db import ControlPlaneDB
from server.realtime import RealtimeEventHub
from server.webhooks import WebhookNotifier
from shared.models import ToolCall

ADMIN_HEADERS = {"X-API-Key": api_module.ADMIN_API_KEY}


@pytest.fixture()
def rt_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    temp_db = ControlPlaneDB(str(tmp_path / "rt_test.db"))
    temp_hub = RealtimeEventHub()
    temp_notifier = WebhookNotifier(slack_url="", teams_url="")

    monkeypatch.setattr(api_module, "db", temp_db)
    monkeypatch.setattr(api_module, "event_hub", temp_hub)
    monkeypatch.setattr(api_module, "notifier", temp_notifier)
    monkeypatch.setattr(api_module, "ALLOW_LEGACY_AGENT_KEY", False)

    client = TestClient(api_module.app)

    # Enroll an agent so all realtime tests exercise per-agent key auth
    tok = client.post(
        "/v1/admin/enrollment-tokens",
        json={"agent_id": "lab-rt-01"},
        headers=ADMIN_HEADERS,
    ).json()["token"]
    enrolled = client.post(
        "/v1/agents/enroll",
        json={"enrollment_token": tok, "agent_id": "lab-rt-01"},
    ).json()
    agent_headers = {"X-API-Key": enrolled["api_key"]}

    # Register agent via initial heartbeat
    client.post(
        "/v1/agents/heartbeat",
        json={"agent_id": "lab-rt-01", "hostname": "rt-host", "os_name": "Linux"},
        headers=agent_headers,
    )
    return client, temp_db, temp_hub, agent_headers


def test_websocket_subsecond_kill_switch_policy_and_approval_push(rt_env) -> None:
    client, _db, _hub, agent_headers = rt_env

    # Create a pending approval first
    req_id = client.post(
        "/v1/approvals",
        json={
            "agent_id": "lab-rt-01",
            "user_goal": "Email QA",
            "call": {"name": "send_email", "args": {"to": "qa@example.com"}},
            "risk_score": 82,
            "reason": "Needs sign-off",
        },
        headers=agent_headers,
    ).json()["request_id"]

    with client.websocket_connect("/v1/agents/lab-rt-01/ws", headers=agent_headers) as ws:
        # 1. Immediate connected handshake with current state
        first = ws.receive_json()
        assert first["event"] == "connected"
        assert first["data"]["kill_switch"] is False
        assert first["data"]["policy_version"] == 1

        # 2. Sub-second kill-switch push
        ks_resp = client.post(
            "/v1/admin/agents/lab-rt-01/kill-switch",
            json={"enabled": True},
            headers=ADMIN_HEADERS,
        )
        assert ks_resp.status_code == 200
        ks_msg = ws.receive_json()
        assert ks_msg["event"] == "kill_switch"
        assert ks_msg["data"] == {"agent_id": "lab-rt-01", "enabled": True}

        # 3. Sub-second policy update broadcast
        pol_resp = client.post(
            "/v1/admin/policies",
            json={"blocked_tools": ["drop_everything"]},
            headers=ADMIN_HEADERS,
        )
        assert pol_resp.status_code == 200
        pol_msg = ws.receive_json()
        assert pol_msg["event"] == "policy_updated"
        assert pol_msg["data"]["version"] == 2

        # 4. Sub-second HITL approval resolution push
        res_resp = client.post(
            f"/v1/approvals/{req_id}/resolve",
            json={"approved": True, "reviewer_note": "Approved"},
            headers=ADMIN_HEADERS,
        )
        assert res_resp.status_code == 200
        appr_msg = ws.receive_json()
        assert appr_msg["event"] == "approval_resolved"
        assert appr_msg["data"]["request_id"] == req_id
        assert appr_msg["data"]["status"] == "APPROVED"


def test_websocket_rejects_unauthenticated_and_spoofed_agent(rt_env) -> None:
    client, _db, _hub, agent_headers = rt_env

    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect(
            "/v1/agents/lab-rt-01/ws", headers={"X-API-Key": "wrong-key"}
        ):
            pass
    assert exc_info.value.code == 1008

    # Identity binding: lab-rt-01 key cannot listen to lab-rt-99 events
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/v1/agents/lab-rt-99/ws", headers=agent_headers):
            pass
    assert exc_info.value.code == 1008


def test_sse_agent_and_admin_streams_and_auth(rt_env) -> None:
    client, _db, _hub, agent_headers = rt_env

    # Agent SSE stream returns connected frame
    r = client.get("/v1/agents/lab-rt-01/events?max_events=1", headers=agent_headers)
    assert r.status_code == 200
    assert "text/event-stream" in r.headers["content-type"]
    assert "event: connected" in r.text
    assert '"policy_version":1' in r.text

    # Identity binding enforced on SSE
    spoof = client.get("/v1/agents/other-agent/events?max_events=1", headers=agent_headers)
    assert spoof.status_code == 403

    # Admin SSE stream requires admin key
    unauth = client.get("/v1/admin/events?max_events=1", headers=agent_headers)
    assert unauth.status_code == 401

    admin_sse = client.get("/v1/admin/events?max_events=1", headers=ADMIN_HEADERS)
    assert admin_sse.status_code == 200
    assert "event: connected" in admin_sse.text


def test_daemon_realtime_event_handling_and_sse_parser(
    rt_env, tmp_path: Path
) -> None:
    client, _db, _hub, agent_headers = rt_env

    daemon = SupervisorDaemon(
        agent_id="lab-rt-01",
        control_plane_url="http://testserver",
        tools={"read_file": lambda path: f"ok:{path}"},
        agent_api_key=agent_headers["X-API-Key"],
        local_db_path=str(tmp_path / "agent_rt.db"),
        http_client=client,
    )

    # Publish v2 policy on server
    client.post(
        "/v1/admin/policies",
        json={"blocked_tools": ["nuke_cluster"]},
        headers=ADMIN_HEADERS,
    )

    # Simulate SSE stream frames arriving at the daemon
    sse_lines = [
        ": keepalive",
        "",
        "event: policy_updated",
        f"data: {json.dumps({'version': 2})}",
        "",
        "event: kill_switch",
        f"data: {json.dumps({'agent_id': 'lab-rt-01', 'enabled': True})}",
        "",
    ]
    daemon._consume_sse_lines(sse_lines)

    # Policy v2 was immediately pulled & Ed25519-verified
    assert daemon.policy.bundle.version == 2
    assert "nuke_cluster" in daemon.policy.bundle.blocked_tools

    # Kill-switch was applied immediately and blocks execution pre-gate
    assert daemon.kill_switch is True
    blocked = daemon.execute(
        "Read log", ToolCall(name="read_file", args={"path": "/workspace/test.log"})
    )
    assert blocked["status"] == "blocked"
    assert blocked["layer"] == "kill_switch"
