from __future__ import annotations

import re

from shared.models import Decision, PolicyBundle, ToolCall, Verdict


class DeterministicPolicy:
    """Layer 1 hard gate driven by a dynamically synced PolicyBundle."""

    def __init__(self, bundle: PolicyBundle | None = None) -> None:
        self.bundle = bundle or PolicyBundle()

    def update_bundle(self, bundle: PolicyBundle) -> None:
        self.bundle = bundle

    def evaluate(self, call: ToolCall) -> Decision:
        b = self.bundle

        if call.name in b.blocked_tools:
            return Decision(
                verdict=Verdict.BLOCK,
                layer="deterministic",
                reason=f"Tool '{call.name}' is explicitly blocked by policy v{b.version}.",
                risk_score=100,
            )

        if call.name in b.safe_read_only:
            path = str(call.args.get("path", b.allowed_base_dir))
            if not path.startswith(b.allowed_base_dir) or ".." in path:
                return Decision(
                    verdict=Verdict.BLOCK,
                    layer="deterministic",
                    reason=f"Path outside workspace: {path}",
                    risk_score=95,
                )
            return Decision(
                verdict=Verdict.ALLOW,
                layer="deterministic",
                reason="Safe read-only action.",
                risk_score=5,
            )

        if call.name == "run_shell":
            cmd = str(call.args.get("command", ""))
            for pattern in b.dangerous_shell_patterns:
                if re.search(pattern, cmd):
                    return Decision(
                        verdict=Verdict.BLOCK,
                        layer="deterministic",
                        reason=f"Matched blocked pattern: {pattern}",
                        risk_score=100,
                    )
            return Decision(
                verdict=Verdict.ESCALATE,
                layer="deterministic",
                reason="Shell command requires LLM review.",
                risk_score=50,
            )

        if call.name in b.high_risk_tools:
            return Decision(
                verdict=Verdict.ESCALATE,
                layer="deterministic",
                reason=f"High-impact tool '{call.name}' flagged for review.",
                risk_score=b.high_risk_tools[call.name],
            )

        return Decision(
            verdict=Verdict.ESCALATE,
            layer="deterministic",
            reason=f"Unknown tool '{call.name}'.",
            risk_score=60,
        )
