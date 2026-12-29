from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Verdict(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    ESCALATE = "ESCALATE"
    REQUIRE_HUMAN = "REQUIRE_HUMAN"


class ToolCall(BaseModel):
    name: str
    args: dict[str, Any] = Field(default_factory=dict)
    worker_reason: str = ""


class Decision(BaseModel):
    verdict: Verdict
    layer: str  # "deterministic", "llm_judge", or "human"
    reason: str
    risk_score: int = 0
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


class PolicyBundle(BaseModel):
    version: int = 1
    safe_read_only: list[str] = Field(
        default_factory=lambda: ["read_file", "list_dir", "search_docs"]
    )
    blocked_tools: list[str] = Field(
        default_factory=lambda: ["delete_production_db", "disable_firewall"]
    )
    high_risk_tools: dict[str, int] = Field(
        default_factory=lambda: {
            "send_email": 75,
            "delete_file": 80,
            "deploy_prod": 90,
            "run_sql": 65,
        }
    )
    dangerous_shell_patterns: list[str] = Field(
        default_factory=lambda: [
            r"\brm\s+-rf\s+/",
            r"\bsudo\b",
            r"\bcurl\b.*\|\s*(sh|bash)",
            r":\(\)\{\s*:\|:&\s*\};:",
        ]
    )
    allowed_base_dir: str = "/workspace/"
    human_risk_threshold: int = 70


class PolicyUpdateRequest(BaseModel):
    safe_read_only: list[str] | None = None
    blocked_tools: list[str] | None = None
    high_risk_tools: dict[str, int] | None = None
    dangerous_shell_patterns: list[str] | None = None
    allowed_base_dir: str | None = None
    human_risk_threshold: int | None = None
    created_by: str = "admin"


class SignedPolicyEnvelope(BaseModel):
    bundle: PolicyBundle
    signature: str
    algorithm: str = "Ed25519"


class HeartbeatRequest(BaseModel):
    agent_id: str
    hostname: str
    os_name: str
    region_tag: str = "us-west"
    agent_version: str = "0.5.0"
    discovered_models: list[str] = Field(default_factory=list)
    discovered_mcp_servers: list[str] = Field(default_factory=list)
    detected_api_key_envs: list[str] = Field(default_factory=list)


class HeartbeatResponse(BaseModel):
    policy_version: int
    kill_switch: bool


class KillSwitchRequest(BaseModel):
    enabled: bool


class ApprovalCreateRequest(BaseModel):
    agent_id: str
    user_goal: str
    call: ToolCall
    risk_score: int
    reason: str


class ApprovalResolveRequest(BaseModel):
    approved: bool
    reviewer_note: str = ""


class AuditEntry(BaseModel):
    agent_id: str
    request_id: str | None = None
    tool_name: str
    args: dict[str, Any] = Field(default_factory=dict)
    layer: str
    verdict: str
    risk_score: int
    reason: str
    timestamp: str


class EnrollmentTokenCreateRequest(BaseModel):
    agent_id: str | None = None
    expires_in_hours: int = Field(default=24, ge=1, le=720)
    created_by: str = "admin"


class AgentEnrollRequest(BaseModel):
    enrollment_token: str
    agent_id: str
    hostname: str = ""
    os_name: str = ""
    region_tag: str = "us-west"


class AgentEnrollResponse(BaseModel):
    agent_id: str
    key_id: str
    api_key: str
    key_prefix: str
    policy_public_key: str
