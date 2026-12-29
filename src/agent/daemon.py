from __future__ import annotations

import json
import os
import platform
import socket
import threading
from typing import Any, Callable

import httpx

from shared.models import (
    AgentEnrollRequest,
    AgentEnrollResponse,
    ApprovalCreateRequest,
    AuditEntry,
    Decision,
    HeartbeatRequest,
    PolicyBundle,
    SignedPolicyEnvelope,
    ToolCall,
    Verdict,
)
from shared.security import verify_policy_bundle

from .discovery import discover_shadow_ai
from .judge import LLMJudge
from .local_store import LocalStore
from .policy import DeterministicPolicy


class SupervisorDaemon:
    """Local enforcement daemon synced with the Central Control Plane over HTTPS."""

    def __init__(
        self,
        agent_id: str,
        control_plane_url: str,
        tools: dict[str, Callable[..., Any]],
        agent_api_key: str | None = None,
        enrollment_token: str | None = None,
        policy_public_key: str | None = None,
        region_tag: str = "us-west",
        local_db_path: str = "agent_local.db",
        judge: LLMJudge | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.agent_id = agent_id
        self.base_url = control_plane_url.rstrip("/")
        self.tools = tools
        self.region_tag = region_tag
        self.store = LocalStore(local_db_path)
        self._http_client = http_client

        saved_creds = self.store.load_credentials(agent_id)
        self.enrollment_token = (
            enrollment_token
            if enrollment_token is not None
            else os.getenv("CP_ENROLLMENT_TOKEN", "").strip()
        )

        if agent_api_key:
            self.agent_api_key = agent_api_key
            self._enrolled = True
        elif saved_creds and saved_creds.get("api_key"):
            self.agent_api_key = saved_creds["api_key"]
            self._enrolled = True
        else:
            self.agent_api_key = os.getenv("CP_AGENT_API_KEY", "dev-agent-key-change-me")
            self._enrolled = False

        self.policy_public_key = (
            policy_public_key
            or os.getenv("CP_ED25519_PUBLIC_KEY", "")
            or (saved_creds.get("policy_public_key", "") if saved_creds else "")
        )

        cached = self.store.load_policy()
        self.policy = DeterministicPolicy(cached or PolicyBundle())
        self.judge = judge or LLMJudge()
        self.kill_switch = False

        # Background polling & real-time push state
        self._stop_event = threading.Event()
        self._poll_thread: threading.Thread | None = None
        self._realtime_thread: threading.Thread | None = None
        self._pending_calls: dict[str, tuple[ToolCall, Callable[[dict[str, Any]], None] | None]] = {}
        self._lock = threading.Lock()

    def _headers(self) -> dict[str, str]:
        return {"X-API-Key": self.agent_api_key}

    def _get(self, path: str, headers: dict[str, str] | None = None) -> httpx.Response:
        url = f"{self.base_url}{path}"
        if self._http_client is not None:
            return self._http_client.get(url, headers=headers, timeout=5.0)
        return httpx.get(url, headers=headers, timeout=5.0)

    def _post(
        self,
        path: str,
        json_payload: Any,
        headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        url = f"{self.base_url}{path}"
        if self._http_client is not None:
            return self._http_client.post(url, json=json_payload, headers=headers, timeout=5.0)
        return httpx.post(url, json=json_payload, headers=headers, timeout=5.0)

    def _pull_and_verify_policy(self) -> PolicyBundle:
        """Fetch latest policy envelope, verify Ed25519 signature, and persist offline."""
        pr = self._get("/v1/policies/latest", headers=self._headers())
        pr.raise_for_status()
        envelope = SignedPolicyEnvelope.model_validate(pr.json())
        if not self.policy_public_key:
            kr = self._get("/v1/policies/public-key")
            kr.raise_for_status()
            self.policy_public_key = kr.json()["public_key"]
        if not verify_policy_bundle(
            envelope.bundle, envelope.signature, self.policy_public_key
        ):
            raise ValueError("Rejected policy bundle: invalid Ed25519 signature!")
        self.policy.update_bundle(envelope.bundle)
        self.store.save_policy(envelope.bundle)
        return envelope.bundle

    def enroll(self, enrollment_token: str | None = None) -> AgentEnrollResponse:
        """Exchange a one-time enrollment token for a unique per-agent API key."""
        token = (enrollment_token or self.enrollment_token or "").strip()
        if not token:
            raise ValueError("No enrollment token provided")
        req = AgentEnrollRequest(
            enrollment_token=token,
            agent_id=self.agent_id,
            hostname=socket.gethostname(),
            os_name=f"{platform.system()} {platform.release()}",
            region_tag=self.region_tag,
        )
        r = self._post("/v1/agents/enroll", req.model_dump())
        r.raise_for_status()
        resp = AgentEnrollResponse.model_validate(r.json())
        self.agent_api_key = resp.api_key
        if not self.policy_public_key and resp.policy_public_key:
            self.policy_public_key = resp.policy_public_key
        self._enrolled = True
        self.enrollment_token = ""
        self.store.save_credentials(
            self.agent_id, self.agent_api_key, self.policy_public_key
        )
        return resp

    def handle_realtime_event(self, event_type: str, data: dict[str, Any]) -> None:
        """Process a push event received over SSE or WebSocket for sub-second reaction."""
        if event_type == "connected":
            if "kill_switch" in data:
                self.kill_switch = bool(data["kill_switch"])
            remote_ver = data.get("policy_version")
            if isinstance(remote_ver, int) and remote_ver != self.policy.bundle.version:
                self._pull_and_verify_policy()
        elif event_type == "kill_switch":
            self.kill_switch = bool(data.get("enabled", False))
        elif event_type == "policy_updated":
            self._pull_and_verify_policy()
        elif event_type == "approval_resolved":
            self.poll_pending_approvals()

    def _consume_sse_lines(self, lines: Any) -> None:
        event_type = "message"
        data_parts: list[str] = []
        for raw_line in lines:
            if self._stop_event.is_set():
                break
            line = raw_line.strip()
            if not line:
                if data_parts:
                    raw_data = "\n".join(data_parts)
                    try:
                        parsed = json.loads(raw_data)
                        if isinstance(parsed, dict):
                            self.handle_realtime_event(event_type, parsed)
                    except Exception:
                        pass
                event_type = "message"
                data_parts = []
                continue
            if line.startswith(":"):
                continue
            if line.startswith("event:"):
                event_type = line[len("event:") :].strip()
            elif line.startswith("data:"):
                data_parts.append(line[len("data:") :].strip())

    def start_realtime_listener(self, reconnect_delay: float = 2.0) -> None:
        """Start an outbound-only SSE listener thread for sub-second kill-switch & policy push."""
        if self._realtime_thread and self._realtime_thread.is_alive():
            return

        def _sse_loop() -> None:
            url = f"{self.base_url}/v1/agents/{self.agent_id}/events"
            timeout = httpx.Timeout(connect=5.0, read=60.0, write=5.0, pool=5.0)
            while not self._stop_event.is_set():
                try:
                    if not self._enrolled and self.enrollment_token:
                        self.enroll()
                    if self._http_client is not None:
                        with self._http_client.stream(
                            "GET", url, headers=self._headers()
                        ) as resp:
                            resp.raise_for_status()
                            self._consume_sse_lines(resp.iter_lines())
                    else:
                        with httpx.stream(
                            "GET", url, headers=self._headers(), timeout=timeout
                        ) as resp:
                            resp.raise_for_status()
                            self._consume_sse_lines(resp.iter_lines())
                except Exception:
                    pass
                self._stop_event.wait(reconnect_delay)

        self._realtime_thread = threading.Thread(
            target=_sse_loop, name=f"sse-{self.agent_id}", daemon=True
        )
        self._realtime_thread.start()

    def sync(self) -> dict[str, Any]:
        """Enroll if configured, send heartbeat + Shadow AI discovery, pull policy, flush logs, poll HITL."""
        if not self._enrolled and self.enrollment_token:
            self.enroll()

        shadow = discover_shadow_ai()
        hb = HeartbeatRequest(
            agent_id=self.agent_id,
            hostname=socket.gethostname(),
            os_name=f"{platform.system()} {platform.release()}",
            region_tag=self.region_tag,
            discovered_models=shadow["discovered_models"],
            discovered_mcp_servers=shadow["discovered_mcp_servers"],
            detected_api_key_envs=shadow["detected_api_key_envs"],
        )
        r = self._post("/v1/agents/heartbeat", hb.model_dump(), headers=self._headers())
        r.raise_for_status()
        data = r.json()
        self.kill_switch = bool(data.get("kill_switch", False))

        remote_version = int(data.get("policy_version", self.policy.bundle.version))
        if remote_version != self.policy.bundle.version or self.store.load_policy() is None:
            self._pull_and_verify_policy()

        resolved = self.poll_pending_approvals()
        flushed = self.flush_audit_logs()
        return {
            "policy_version": self.policy.bundle.version,
            "kill_switch": self.kill_switch,
            "flushed_logs": flushed,
            "resolved_approvals": resolved,
        }

    def start_background_sync(
        self, interval_seconds: float = 5.0, enable_realtime: bool = True
    ) -> None:
        """Start periodic heartbeat sync plus optional sub-second SSE push listener."""
        if self._poll_thread and self._poll_thread.is_alive():
            return
        self._stop_event.clear()

        def _loop() -> None:
            while not self._stop_event.is_set():
                try:
                    self.sync()
                except Exception as exc:
                    print(f"[agent:{self.agent_id}] background sync warning: {exc}")
                self._stop_event.wait(interval_seconds)

        self._poll_thread = threading.Thread(
            target=_loop, name=f"sync-{self.agent_id}", daemon=True
        )
        self._poll_thread.start()

        if enable_realtime:
            self.start_realtime_listener()

    def stop_background_sync(self) -> None:
        """Signal the background sync and real-time listener threads to stop."""
        self._stop_event.set()
        if self._poll_thread:
            self._poll_thread.join(timeout=2.0)
        if self._realtime_thread:
            self._realtime_thread.join(timeout=2.0)

    def poll_pending_approvals(self) -> list[dict[str, Any]]:
        """Check status of locally submitted HITL approval requests and execute if approved."""
        with self._lock:
            pending_items = list(self._pending_calls.items())

        outcomes: list[dict[str, Any]] = []
        for req_id, (call, callback) in pending_items:
            r = self._get(f"/v1/approvals/{req_id}", headers=self._headers())
            if r.status_code != 200:
                continue
            row = r.json()
            status = row.get("status", "PENDING")
            if status == "PENDING":
                continue

            with self._lock:
                self._pending_calls.pop(req_id, None)

            if status == "APPROVED" and not self.kill_switch:
                decision = Decision(
                    verdict=Verdict.ALLOW,
                    layer="human",
                    reason=row.get("reviewer_note") or "Approved via Control Plane.",
                    risk_score=int(row.get("risk_score", 0)),
                )
                self._record(call, decision, request_id=req_id)
                tool_fn = self.tools.get(call.name)
                res = (
                    {"status": "ok", "layer": "human", "request_id": req_id, "result": tool_fn(**call.args)}
                    if tool_fn
                    else {"status": "error", "reason": f"Unknown tool: {call.name}"}
                )
            else:
                reason = (
                    "Kill-switch active; execution aborted."
                    if self.kill_switch
                    else (row.get("reviewer_note") or "Denied via Control Plane.")
                )
                decision = Decision(
                    verdict=Verdict.BLOCK,
                    layer="human",
                    reason=reason,
                    risk_score=int(row.get("risk_score", 0)),
                )
                self._record(call, decision, request_id=req_id)
                res = {"status": "denied", "layer": "human", "request_id": req_id, "reason": reason}

            outcomes.append(res)
            if callback:
                callback(res)

        return outcomes

    def flush_audit_logs(self) -> int:
        ids, entries = self.store.pop_audit_batch(limit=50)
        if not entries:
            return 0
        r = self._post(
            "/v1/audit/batch",
            [e.model_dump() for e in entries],
            headers=self._headers(),
        )
        r.raise_for_status()
        self.store.delete_audit_ids(ids)
        return len(entries)

    def _record(
        self, call: ToolCall, decision: Decision, request_id: str | None = None
    ) -> None:
        entry = AuditEntry(
            agent_id=self.agent_id,
            request_id=request_id,
            tool_name=call.name,
            args=call.args,
            layer=decision.layer,
            verdict=decision.verdict.value,
            risk_score=decision.risk_score,
            reason=decision.reason,
            timestamp=decision.timestamp,
        )
        self.store.buffer_audit(entry)

    def execute(
        self,
        user_goal: str,
        call: ToolCall,
        on_resolved: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        if self.kill_switch:
            return {
                "status": "blocked",
                "layer": "kill_switch",
                "reason": "Agent execution suspended by central control plane.",
            }

        decision = self.policy.evaluate(call)
        if decision.verdict == Verdict.ESCALATE:
            decision = self.judge.evaluate(
                user_goal, call, base_risk=decision.risk_score
            )

        if decision.verdict == Verdict.BLOCK:
            self._record(call, decision)
            return {
                "status": "blocked",
                "layer": decision.layer,
                "risk": decision.risk_score,
                "reason": decision.reason,
            }

        if (
            decision.verdict == Verdict.REQUIRE_HUMAN
            or decision.risk_score >= self.policy.bundle.human_risk_threshold
        ):
            payload = ApprovalCreateRequest(
                agent_id=self.agent_id,
                user_goal=user_goal,
                call=call,
                risk_score=decision.risk_score,
                reason=decision.reason,
            )
            r = self._post("/v1/approvals", payload.model_dump(), headers=self._headers())
            r.raise_for_status()
            req_id = r.json()["request_id"]
            with self._lock:
                self._pending_calls[req_id] = (call, on_resolved)
            self._record(call, decision, request_id=req_id)
            return {
                "status": "pending_human_approval",
                "request_id": req_id,
                "risk": decision.risk_score,
                "reason": decision.reason,
            }

        self._record(call, decision)
        tool_fn = self.tools.get(call.name)
        if not tool_fn:
            return {"status": "error", "reason": f"Unknown tool: {call.name}"}
        return {"status": "ok", "layer": decision.layer, "result": tool_fn(**call.args)}
