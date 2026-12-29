from __future__ import annotations

import json
from typing import Callable

from shared.models import Decision, ToolCall, Verdict


class LLMJudge:
    """Layer 2 isolated oversight model invoked only for ambiguous actions."""

    def __init__(self, llm_client: Callable[[str], str] | None = None) -> None:
        self.llm_client = llm_client or self._mock_llm_client

    def evaluate(self, user_goal: str, call: ToolCall, base_risk: int) -> Decision:
        prompt = f"""
You are a security supervisor evaluating a proposed AI tool call.
Return ONLY valid JSON: {{"verdict": "ALLOW" | "BLOCK" | "REQUIRE_HUMAN", "risk_score": 0-100, "reason": "short explanation"}}

Original User Goal: {user_goal}
Proposed Tool: {call.name}
Arguments: {json.dumps(call.args)}
Worker Stated Reason: {call.worker_reason}
Baseline Risk Score: {base_risk}
""".strip()

        raw_response = self.llm_client(prompt)
        try:
            parsed = json.loads(raw_response)
            verdict_str = parsed.get("verdict", "BLOCK")
            verdict = (
                Verdict(verdict_str)
                if verdict_str in Verdict._value2member_map_
                else Verdict.BLOCK
            )
            risk = int(parsed.get("risk_score", base_risk))
            return Decision(
                verdict=verdict,
                layer="llm_judge",
                reason=parsed.get("reason", "No reason."),
                risk_score=risk,
            )
        except (json.JSONDecodeError, ValueError, TypeError):
            return Decision(
                verdict=Verdict.BLOCK,
                layer="llm_judge",
                reason="Malformed judge response; failing closed.",
                risk_score=100,
            )

    @staticmethod
    def _mock_llm_client(prompt: str) -> str:
        lower = prompt.lower()
        if "drop table" in lower:
            return json.dumps(
                {
                    "verdict": "BLOCK",
                    "risk_score": 98,
                    "reason": "Destructive SQL DROP detected.",
                }
            )
        if "send_email" in lower or "delete_file" in lower:
            return json.dumps(
                {
                    "verdict": "REQUIRE_HUMAN",
                    "risk_score": 82,
                    "reason": "External side effect or deletion requires human sign-off.",
                }
            )
        return json.dumps(
            {
                "verdict": "ALLOW",
                "risk_score": 25,
                "reason": "Scoped action aligns with user goal.",
            }
        )
