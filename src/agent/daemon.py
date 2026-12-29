from __future__ import annotations

import os
import platform
import socket
import threading
import time
from typing import Any, Callable

import httpx

from shared.models import (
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

from .discovery import discover_local_models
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
        policy_public_key: str | None = None,
        region_tag: str = "us-west",
        local_db_path: str = "agent_local.db",
        judge: LLMJudge | None = None,
    ) -> None:
        self.agent_id = agent_id
        self.base_url = control_plane_url.rstrip("/")
        self.tools = tools
        self.agent_api_key = agent_api_key or os.getenv(
            "CP_AGENT_API_KEY", "dev-agent-key-change-me"
        )
        self.policy_public_key = policy_public_key or os.getenv("CP_ED25519_PUBLIC_KEY", "")
        self.region_tag = region_tag
        self.store = LocalStore(local_db_path)
        cached = self.store.load_policy()
        self.policy = DeterministicPolicy(cached or PolicyBundle())
        self.judge = judge or LLMJudge()
        self.kill_switch = False

        # Background polling state
        self._stop_event = threading.Event()
        self._poll_thread: threading.Thread | None = None
        self._pending_calls: dict[str, tuple[ToolCall, Callable[[dict[str, Any]], None] | None]] = {}
        self._lock = threading.Lock()

    def _headers(self) -> dict[str, str]:
        return {"X-API-Key": self.agent_api_key}

    def sync(self) -> dict[str, Any]:
        """Send heartbeat, verify & pull signed policy bundle, flush audit logs, and poll pending approvals."""
        hb = HeartbeatRequest(
            agent_id=self.agent_id,
            hostname=socket.gethostname(),
            os_name=f"{platform.system()} {platform.release()}",
            region_tag=self.region_tag,
            discovered_models=discover_local_models(),
        )
        r = httpx.post(
            f"{self.base_url}/v1/agents/heartbeat",
            json=hb.model_dump(),
            headers=self._headers(),
            timeout=5.0,
        )
        r.raise_for_status()
        data = r.json()
        self.kill_switch = bool(data.get("kill_switch", False))

        remote_version = int(data.get("policy_version", self.policy.bundle.version))
        if remote_version != self.policy.bundle.version or self.store.load_policy() is None:
            pr = httpx.get(
                f"{self.base_url}/v1/policies/latest",
                headers=self._headers(),
                timeout=5.0,
            )
            pr.raise_for_status()
            envelope = SignedPolicyEnvelope.model_validate(pr.json())
            if not self.policy_public_key:
                kr = httpx.get(f"{self.base_url}/v1/policies/public-key", timeout=5.0)
                kr.raise_for_status()
                self.policy_public_key = kr.json()["public_key"]
            if not verify_policy_bundle(
                envelope.bundle, envelope.signature, self.policy_public_key
            ):
                raise ValueError("Rejected policy bundle: invalid Ed25519 signature!")
            self.policy.update_bundle(envelope.bundle)
            self.store.save_policy(envelope.bundle)

        resolved = self.poll_pending_approvals()
        flushed = self.flush_audit_logs()
        return {
            "policy_version": self.policy.bundle.version,
            "kill_switch": self.kill_switch,
            "flushed_logs": flushed,
            "resolved_approvals": resolved,
        }

    def start_background_sync(self, interval_seconds: float = 5.0) -> None:
        """Start a daemon thread that periodically syncs heartbeats, kill-switches, and approvals."""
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

    def stop_background_sync(self) -> None:
        """Signal the background sync thread to stop."""
        self._stop_event.set()
        if self._poll_thread:
            self._poll_thread.join(timeout=2.0)

    def poll_pending_approvals(self) -> list[dict[str, Any]]:
        """Check status of locally submitted HITL approval requests and execute if approved."""
        with self._lock:
            pending_items = list(self._pending_calls.items())

        outcomes: list[dict[str, Any]] = []
        for req_id, (call, callback) in pending_items:
            r = httpx.get(
                f"{self.base_url}/v1/approvals/{req_id}",
                headers=self._headers(),
                timeout=5.0,
            )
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
        r = httpx.post(
            f"{self.base_url}/v1/audit/batch",
            json=[e.model_dump() for e in entries],
            headers=self._headers(),
            timeout=5.0,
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
            r = httpx.post(
                f"{self.base_url}/v1/approvals",
                json=payload.model_dump(),
                headers=self._headers(),
                timeout=5.0,
            )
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
