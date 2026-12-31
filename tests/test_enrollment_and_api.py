from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

import server.api as api_module
from agent.daemon import SupervisorDaemon
from server.db import ControlPlaneDB
from server.webhooks import WebhookNotifier
from shared.models import ToolCall

ADMIN_HEADERS = {"X-API-Key": api_module.ADMIN_API_KEY}


@pytest.fixture()
def test_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    temp_db = ControlPlaneDB(str(tmp_path / "cp_test.db"))
    webhook_events: list[tuple[str, dict]] = []

    def webhook_handler(request: httpx.Request) -> httpx.Response:
        webhook_events.append((str(request.url), json.loads(request.content)))
        return httpx.Response(200, text="ok")

    mock_http = httpx.Client(transport=httpx.MockTransport(webhook_handler))
    temp_notifier = WebhookNotifier(
        slack_url="https://hooks.slack.example/test",
        teams_url="https://outlook.office.example/test",
        http_client=mock_http,
    )

    monkeypatch.setattr(api_module, "db", temp_db)
    monkeypatch.setattr(api_module, "notifier", temp_notifier)
    monkeypatch.setattr(api_module, "ALLOW_LEGACY_AGENT_KEY", False)

    client = TestClient(api_module.app)
    return client, temp_db, webhook_events


def test_enrollment_lifecycle_identity_binding_and_revocation(test_env) -> None:
    client, temp_db, webhook_events = test_env

    # 1. Legacy shared key rejected when ALLOW_LEGACY_AGENT_KEY=False
    r = client.get(
        "/v1/policies/latest", headers={"X-API-Key": api_module.AGENT_API_KEY}
    )
    assert r.status_code == 401

    # 2. Admin mints a one-time enrollment token locked to lab-pc-01
    r = client.post(
        "/v1/admin/enrollment-tokens",
        json={"agent_id": "lab-pc-01", "expires_in_hours": 12},
        headers=ADMIN_HEADERS,
    )
    assert r.status_code == 200
    token_data = r.json()
    raw_token = token_data["token"]
    assert raw_token.startswith("sp_enr_")

    # Verify token is never stored plaintext in SQLite
    with temp_db._connect() as conn:
        row = conn.execute(
            "SELECT token_hash FROM enrollment_tokens WHERE token_id = ?",
            (token_data["token_id"],),
        ).fetchone()
        assert row["token_hash"] != raw_token

    # 3. Wrong agent_id cannot redeem locked token
    bad_enroll = client.post(
        "/v1/agents/enroll",
        json={"enrollment_token": raw_token, "agent_id": "evil-pc"},
    )
    assert bad_enroll.status_code == 401

    # 4. Correct agent_id redeems token and receives unique sp_agt_* key
    enroll = client.post(
        "/v1/agents/enroll",
        json={
            "enrollment_token": raw_token,
            "agent_id": "lab-pc-01",
            "hostname": "lab-host-1",
            "os_name": "Linux",
        },
    )
    assert enroll.status_code == 200
    enrolled = enroll.json()
    agent_key = enrolled["api_key"]
    key_id = enrolled["key_id"]
    assert agent_key.startswith("sp_agt_")
    assert enrolled["policy_public_key"] == api_module.POLICY_PUBLIC_KEY

    # 5. Replaying one-time enrollment token fails
    replay = client.post(
        "/v1/agents/enroll",
        json={"enrollment_token": raw_token, "agent_id": "lab-pc-01"},
    )
    assert replay.status_code == 401

    # 6. Per-agent key CANNOT access admin endpoints (Dual-Key Isolation)
    admin_attempt = client.get(
        "/v1/admin/agents", headers={"X-API-Key": agent_key}
    )
    assert admin_attempt.status_code == 401

    # 7. Anti-spoofing: lab-pc-01 key cannot heartbeat as another agent
    spoof_hb = client.post(
        "/v1/agents/heartbeat",
        json={
            "agent_id": "lab-pc-99",
            "hostname": "spoof",
            "os_name": "Linux",
        },
        headers={"X-API-Key": agent_key},
    )
    assert spoof_hb.status_code == 403

    # 8. Legitimate heartbeat with Shadow AI telemetry succeeds
    hb = client.post(
        "/v1/agents/heartbeat",
        json={
            "agent_id": "lab-pc-01",
            "hostname": "lab-host-1",
            "os_name": "Linux",
            "discovered_models": ["ollama:llama3.1:8b", "vllm:qwen2.5"],
            "discovered_mcp_servers": ["mcp:cursor:github"],
            "detected_api_key_envs": ["OPENAI_API_KEY"],
        },
        headers={"X-API-Key": agent_key},
    )
    assert hb.status_code == 200
    agents = client.get("/v1/admin/agents", headers=ADMIN_HEADERS).json()
    assert len(agents) == 1
    assert agents[0]["discovered_models"] == ["ollama:llama3.1:8b", "vllm:qwen2.5"]
    assert agents[0]["discovered_mcp_servers"] == ["mcp:cursor:github"]
    assert agents[0]["detected_api_key_envs"] == ["OPENAI_API_KEY"]

    # 9. Creating an approval triggers Slack & Teams webhooks
    appr = client.post(
        "/v1/approvals",
        json={
            "agent_id": "lab-pc-01",
            "user_goal": "Send email",
            "call": {"name": "send_email", "args": {"to": "ops@example.com"}},
            "risk_score": 82,
            "reason": "External email",
        },
        headers={"X-API-Key": agent_key},
    )
    assert appr.status_code == 200
    assert len(webhook_events) == 2

    # 10. Toggling kill-switch triggers Slack & Teams webhooks
    ks = client.post(
        "/v1/admin/agents/lab-pc-01/kill-switch",
        json={"enabled": True},
        headers=ADMIN_HEADERS,
    )
    assert ks.status_code == 200
    assert len(webhook_events) == 4

    # 11. Revoking the agent key immediately denies further requests
    rev = client.post(
        f"/v1/admin/agent-keys/{key_id}/revoke", headers=ADMIN_HEADERS
    )
    assert rev.status_code == 200
    assert rev.json()["revoked"] is True

    denied = client.post(
        "/v1/agents/heartbeat",
        json={"agent_id": "lab-pc-01", "hostname": "lab-host-1", "os_name": "Linux"},
        headers={"X-API-Key": agent_key},
    )
    assert denied.status_code == 401


def test_supervisor_daemon_auto_enrollment_and_persistence(
    test_env, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, _temp_db, _webhook_events = test_env

    # Stub discovery so test runs fast without touching localhost sockets or host files
    monkeypatch.setattr(
        "agent.daemon.discover_shadow_ai",
        lambda: {
            "discovered_models": ["ollama:llama3.1:8b"],
            "discovered_mcp_servers": ["mcp:cursor:filesystem"],
            "detected_api_key_envs": ["GEMINI_API_KEY"],
        },
    )

    tok_resp = client.post(
        "/v1/admin/enrollment-tokens",
        json={"agent_id": "lab-pc-e2e"},
        headers=ADMIN_HEADERS,
    )
    raw_token = tok_resp.json()["token"]
    local_db = str(tmp_path / "agent_local.db")

    daemon = SupervisorDaemon(
        agent_id="lab-pc-e2e",
        control_plane_url="http://testserver",
        tools={"read_file": lambda path: f"ok:{path}"},
        enrollment_token=raw_token,
        local_db_path=local_db,
        http_client=client,
    )

    sync_res = daemon.sync()
    assert sync_res["policy_version"] == 1
    assert daemon.agent_api_key.startswith("sp_agt_")
    assert daemon.enrollment_token == ""

    # Execute a safe tool call and flush audit logs
    exec_res = daemon.execute(
        "Read log",
        ToolCall(name="read_file", args={"path": "/workspace/test.log"}),
    )
    assert exec_res["status"] == "ok"
    assert daemon.flush_audit_logs() == 1

    # Verify hash chain integrity on Control Plane
    chain = client.get("/v1/admin/audit/verify", headers=ADMIN_HEADERS).json()
    assert chain["valid"] is True
    assert chain["checked"] == 1

    # Restart daemon WITHOUT enrollment token: it must reload persisted credentials from agent_local.db
    daemon_restarted = SupervisorDaemon(
        agent_id="lab-pc-e2e",
        control_plane_url="http://testserver",
        tools={"read_file": lambda path: f"ok:{path}"},
        local_db_path=local_db,
        http_client=client,
    )
    assert daemon_restarted.agent_api_key == daemon.agent_api_key
    assert daemon_restarted.sync()["policy_version"] == 1


def test_brand_assets_and_favicon_served(test_env) -> None:
    client, _temp_db, _webhook_events = test_env

    dash = client.get("/")
    assert dash.status_code == 200
    assert "/assets/shearpin-logo-dark.svg" in dash.text
    assert "/assets/favicon.svg" in dash.text

    logo = client.get("/assets/shearpin-logo-dark.svg")
    assert logo.status_code == 200
    assert "ShearPin Labs" in logo.text

    fav_svg = client.get("/assets/favicon.svg")
    assert fav_svg.status_code == 200

    fav_ico = client.get("/favicon.ico")
    assert fav_ico.status_code == 200
