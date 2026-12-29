from __future__ import annotations

import json
import logging
import os
from typing import Any

import httpx

logger = logging.getLogger("shearpin.webhooks")


class WebhookNotifier:
    """Best-effort Slack and Microsoft Teams webhook dispatcher for security events.

    Never raises on network errors so webhook outages never block Control Plane API calls.
    Never exposes raw webhook URLs in status summaries.
    """

    def __init__(
        self,
        slack_url: str | None = None,
        teams_url: str | None = None,
        dashboard_url: str | None = None,
        timeout: float = 5.0,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.slack_url = (
            slack_url
            if slack_url is not None
            else os.getenv("CP_SLACK_WEBHOOK_URL", "").strip()
        )
        self.teams_url = (
            teams_url
            if teams_url is not None
            else os.getenv("CP_TEAMS_WEBHOOK_URL", "").strip()
        )
        self.dashboard_url = (
            dashboard_url
            if dashboard_url is not None
            else os.getenv("CP_DASHBOARD_URL", "http://127.0.0.1:8000/").strip()
        )
        self.timeout = timeout
        self._http_client = http_client

    def status(self) -> dict[str, Any]:
        return {
            "slack_configured": bool(self.slack_url),
            "teams_configured": bool(self.teams_url),
            "dashboard_url": self.dashboard_url,
        }

    def _post_json(self, url: str, payload: dict[str, Any], channel: str) -> bool:
        try:
            if self._http_client is not None:
                resp = self._http_client.post(url, json=payload, timeout=self.timeout)
            else:
                resp = httpx.post(url, json=payload, timeout=self.timeout)
            resp.raise_for_status()
            return True
        except Exception as exc:
            logger.warning("Failed to deliver %s webhook alert: %s", channel, exc)
            return False

    def build_slack_approval_payload(self, approval: dict[str, Any]) -> dict[str, Any]:
        args_preview = json.dumps(approval.get("args", {}), sort_keys=True)
        if len(args_preview) > 200:
            args_preview = args_preview[:197] + "..."
        req_id = approval.get("request_id", "unknown")
        agent_id = approval.get("agent_id", "unknown")
        tool_name = approval.get("tool_name", "unknown")
        risk = approval.get("risk_score", 0)
        goal = approval.get("user_goal", "")
        reason = approval.get("reason", "")

        fallback = (
            f"[ShearPin HITL Pending] {agent_id} requested `{tool_name}` "
            f"(risk {risk}, request {req_id})"
        )
        return {
            "text": fallback,
            "blocks": [
                {
                    "type": "header",
                    "text": {
                        "type": "plain_text",
                        "text": "ShearPin Labs — HITL Approval Required",
                    },
                },
                {
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Request ID:*\n`{req_id}`"},
                        {"type": "mrkdwn", "text": f"*Agent:*\n`{agent_id}`"},
                        {"type": "mrkdwn", "text": f"*Tool:*\n`{tool_name}`"},
                        {"type": "mrkdwn", "text": f"*Risk Score:*\n*{risk}/100*"},
                    ],
                },
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": (
                            f"*User Goal:* {goal}\n"
                            f"*Reason:* {reason}\n"
                            f"*Args:* `{args_preview}`"
                        ),
                    },
                },
                {
                    "type": "context",
                    "elements": [
                        {
                            "type": "mrkdwn",
                            "text": f"Review in Admin Dashboard: {self.dashboard_url}",
                        }
                    ],
                },
            ],
        }

    def build_teams_approval_payload(self, approval: dict[str, Any]) -> dict[str, Any]:
        args_preview = json.dumps(approval.get("args", {}), sort_keys=True)
        if len(args_preview) > 200:
            args_preview = args_preview[:197] + "..."
        return {
            "type": "message",
            "attachments": [
                {
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "contentUrl": None,
                    "content": {
                        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "type": "AdaptiveCard",
                        "version": "1.4",
                        "body": [
                            {
                                "type": "TextBlock",
                                "size": "Medium",
                                "weight": "Bolder",
                                "color": "Warning",
                                "text": "ShearPin Labs — HITL Approval Required",
                            },
                            {
                                "type": "FactSet",
                                "facts": [
                                    {"title": "Request ID", "value": str(approval.get("request_id", ""))},
                                    {"title": "Agent", "value": str(approval.get("agent_id", ""))},
                                    {"title": "Tool", "value": str(approval.get("tool_name", ""))},
                                    {"title": "Risk Score", "value": f"{approval.get('risk_score', 0)}/100"},
                                    {"title": "Goal", "value": str(approval.get("user_goal", ""))},
                                    {"title": "Reason", "value": str(approval.get("reason", ""))},
                                    {"title": "Args", "value": args_preview},
                                    {"title": "Dashboard", "value": self.dashboard_url},
                                ],
                            },
                        ],
                    },
                }
            ],
        }

    def build_slack_kill_switch_payload(
        self, agent_id: str, enabled: bool, hostname: str = ""
    ) -> dict[str, Any]:
        state = "ACTIVATED (SUSPENDED)" if enabled else "DEACTIVATED (RESUMED)"
        host_suffix = f" ({hostname})" if hostname else ""
        fallback = f"[ShearPin Kill-Switch] {agent_id}{host_suffix} -> {state}"
        return {
            "text": fallback,
            "blocks": [
                {
                    "type": "header",
                    "text": {
                        "type": "plain_text",
                        "text": f"ShearPin Labs — Kill-Switch {state}",
                    },
                },
                {
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Agent:*\n`{agent_id}`"},
                        {"type": "mrkdwn", "text": f"*Hostname:*\n`{hostname or 'unknown'}`"},
                        {"type": "mrkdwn", "text": f"*Status:*\n*{state}*"},
                    ],
                },
                {
                    "type": "context",
                    "elements": [
                        {
                            "type": "mrkdwn",
                            "text": f"Control Plane Dashboard: {self.dashboard_url}",
                        }
                    ],
                },
            ],
        }

    def build_teams_kill_switch_payload(
        self, agent_id: str, enabled: bool, hostname: str = ""
    ) -> dict[str, Any]:
        state = "ACTIVATED (SUSPENDED)" if enabled else "DEACTIVATED (RESUMED)"
        color = "Attention" if enabled else "Good"
        return {
            "type": "message",
            "attachments": [
                {
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "contentUrl": None,
                    "content": {
                        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "type": "AdaptiveCard",
                        "version": "1.4",
                        "body": [
                            {
                                "type": "TextBlock",
                                "size": "Medium",
                                "weight": "Bolder",
                                "color": color,
                                "text": f"ShearPin Labs — Kill-Switch {state}",
                            },
                            {
                                "type": "FactSet",
                                "facts": [
                                    {"title": "Agent", "value": agent_id},
                                    {"title": "Hostname", "value": hostname or "unknown"},
                                    {"title": "Status", "value": state},
                                    {"title": "Dashboard", "value": self.dashboard_url},
                                ],
                            },
                        ],
                    },
                }
            ],
        }

    def notify_approval_pending(self, approval: dict[str, Any]) -> dict[str, bool]:
        results: dict[str, bool] = {}
        if self.slack_url:
            results["slack"] = self._post_json(
                self.slack_url,
                self.build_slack_approval_payload(approval),
                "slack",
            )
        if self.teams_url:
            results["teams"] = self._post_json(
                self.teams_url,
                self.build_teams_approval_payload(approval),
                "teams",
            )
        return results

    def notify_kill_switch(
        self, agent_id: str, enabled: bool, hostname: str = ""
    ) -> dict[str, bool]:
        results: dict[str, bool] = {}
        if self.slack_url:
            results["slack"] = self._post_json(
                self.slack_url,
                self.build_slack_kill_switch_payload(agent_id, enabled, hostname),
                "slack",
            )
        if self.teams_url:
            results["teams"] = self._post_json(
                self.teams_url,
                self.build_teams_kill_switch_payload(agent_id, enabled, hostname),
                "teams",
            )
        return results

    def send_test_alert(self) -> dict[str, bool]:
        results: dict[str, bool] = {}
        if self.slack_url:
            results["slack"] = self._post_json(
                self.slack_url,
                {"text": f"[ShearPin Labs] Test webhook alert from {self.dashboard_url}"},
                "slack",
            )
        if self.teams_url:
            results["teams"] = self._post_json(
                self.teams_url,
                {
                    "type": "message",
                    "attachments": [
                        {
                            "contentType": "application/vnd.microsoft.card.adaptive",
                            "contentUrl": None,
                            "content": {
                                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                                "type": "AdaptiveCard",
                                "version": "1.4",
                                "body": [
                                    {
                                        "type": "TextBlock",
                                        "weight": "Bolder",
                                        "text": "ShearPin Labs — Test Webhook Alert",
                                    },
                                    {
                                        "type": "TextBlock",
                                        "text": f"Webhook delivery verified from {self.dashboard_url}",
                                    },
                                ],
                            },
                        }
                    ],
                },
                "teams",
            )
        return results
