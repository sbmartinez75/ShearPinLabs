from __future__ import annotations

from agent.policy import DeterministicPolicy
from shared.models import PolicyBundle, ToolCall, Verdict


def test_dynamic_policy_blocks_custom_tool() -> None:
    bundle = PolicyBundle(version=2, blocked_tools=["wipe_disk"])
    policy = DeterministicPolicy(bundle)
    decision = policy.evaluate(ToolCall(name="wipe_disk", args={}))
    assert decision.verdict == Verdict.BLOCK
    assert "v2" in decision.reason


def test_policy_allows_workspace_read() -> None:
    policy = DeterministicPolicy()
    decision = policy.evaluate(ToolCall(name="read_file", args={"path": "/workspace/a.log"}))
    assert decision.verdict == Verdict.ALLOW


def test_policy_blocks_path_traversal() -> None:
    policy = DeterministicPolicy()
    decision = policy.evaluate(
        ToolCall(name="read_file", args={"path": "/workspace/../etc/passwd"})
    )
    assert decision.verdict == Verdict.BLOCK
