from __future__ import annotations

import json

import httpx

from server.webhooks import WebhookNotifier


def test_slack_and_teams_approval_alerts() -> None:
    received: list[tuple[str, dict]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        received.append((str(request.url), json.loads(request.content)))
        return httpx.Response(200, text="ok")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    notifier = WebhookNotifier(
        slack_url="https://hooks.slack.example/services/T000/B000/SECRET",
        teams_url="https://outlook.office.example/webhook/SECRET",
        dashboard_url="https://cp.shearpin.local/",
        http_client=client,
    )

    # Secret hygiene: status() must never expose raw webhook URLs
    st = notifier.status()
    assert st["slack_configured"] is True
    assert st["teams_configured"] is True
    assert "SECRET" not in json.dumps(st)

    res = notifier.notify_approval_pending(
        {
            "request_id": "req_12345678",
            "agent_id": "lab-pc-01",
            "tool_name": "send_email",
            "args": {"to": "qa@example.com"},
            "risk_score": 82,
            "user_goal": "Email QA report",
            "reason": "External side effect",
        }
    )
    assert res == {"slack": True, "teams": True}
    assert len(received) == 2

    slack_url, slack_body = received[0]
    assert "hooks.slack.example" in slack_url
    assert "req_12345678" in slack_body["text"]
    assert any(b["type"] == "header" for b in slack_body["blocks"])

    teams_url, teams_body = received[1]
    assert "outlook.office.example" in teams_url
    assert teams_body["type"] == "message"
    card = teams_body["attachments"][0]["content"]
    assert card["type"] == "AdaptiveCard"
    facts = {f["title"]: f["value"] for f in card["body"][1]["facts"]}
    assert facts["Request ID"] == "req_12345678"
    assert facts["Tool"] == "send_email"


def test_kill_switch_alert_and_network_failure_non_blocking() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if "slack" in str(request.url):
            return httpx.Response(500, text="Slack down")
        return httpx.Response(200, text="ok")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    notifier = WebhookNotifier(
        slack_url="https://hooks.slack.example/bad",
        teams_url="https://outlook.office.example/good",
        http_client=client,
    )

    res = notifier.notify_kill_switch("lab-pc-01", enabled=True, hostname="lab-host")
    assert res == {"slack": False, "teams": True}
