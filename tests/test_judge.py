from __future__ import annotations

import json

import httpx
import pytest

from agent.judge import (
    LLMJudge,
    OllamaJudgeClient,
    OpenAICompatibleJudgeClient,
    build_judge_client_from_env,
)
from shared.models import ToolCall, Verdict


def test_ollama_judge_happy_path() -> None:
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "message": {
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "verdict": "REQUIRE_HUMAN",
                            "risk_score": 85,
                            "reason": "Production deploy requires sign-off.",
                        }
                    ),
                }
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    adapter = OllamaJudgeClient(
        base_url="http://127.0.0.1:11434",
        model="llama3.1:8b",
        http_client=client,
    )
    judge = LLMJudge(llm_client=adapter, provider="ollama")
    decision = judge.evaluate(
        "Deploy release",
        ToolCall(name="deploy_prod", args={"version": "1.2.3"}, worker_reason="Ship"),
        base_risk=90,
    )

    assert captured["url"] == "http://127.0.0.1:11434/api/chat"
    assert captured["body"]["format"] == "json"
    assert captured["body"]["stream"] is False
    assert decision.verdict == Verdict.REQUIRE_HUMAN
    assert decision.risk_score == 85
    assert decision.layer == "llm_judge"


def test_openai_compatible_judge_happy_path_and_code_fence() -> None:
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["auth"] = request.headers.get("authorization")
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": '```json\n{"verdict": "ALLOW", "risk_score": 18, "reason": "Benign query."}\n```'
                        }
                    }
                ]
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    adapter = OpenAICompatibleJudgeClient(
        base_url="https://api.example.com/v1",
        model="gpt-4o-mini",
        api_key="test-secret-key",
        http_client=client,
    )
    judge = LLMJudge(llm_client=adapter, provider="openai_compatible")
    decision = judge.evaluate(
        "Check table counts",
        ToolCall(name="run_sql", args={"query": "SELECT COUNT(*) FROM logs"}),
        base_risk=65,
    )

    assert captured["url"] == "https://api.example.com/v1/chat/completions"
    assert captured["auth"] == "Bearer test-secret-key"
    assert decision.verdict == Verdict.ALLOW
    assert decision.risk_score == 18


@pytest.mark.parametrize(
    "raw_response",
    [
        "not valid json",
        "",
        "[]",
        json.dumps({"verdict": "ESCALATE", "risk_score": 50, "reason": "Invalid for judge"}),
        json.dumps({"verdict": "MAYBE", "risk_score": 20, "reason": "Unknown verdict"}),
        json.dumps({"risk_score": 10, "reason": "Missing verdict"}),
        json.dumps({"verdict": "ALLOW", "risk_score": 150, "reason": "Out of bounds"}),
        json.dumps({"verdict": "ALLOW", "risk_score": -5, "reason": "Negative"}),
        json.dumps({"verdict": "ALLOW", "risk_score": True, "reason": "Bool risk"}),
    ],
)
def test_judge_fails_closed_on_malformed_or_invalid_outputs(raw_response: str) -> None:
    judge = LLMJudge(llm_client=lambda _prompt: raw_response)
    decision = judge.evaluate(
        "Any goal",
        ToolCall(name="run_sql", args={"query": "SELECT 1"}),
        base_risk=50,
    )
    assert decision.verdict == Verdict.BLOCK
    assert decision.risk_score == 100
    assert decision.layer == "llm_judge"


def test_judge_fails_closed_on_transport_error() -> None:
    def failing_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="Service Unavailable")

    client = httpx.Client(transport=httpx.MockTransport(failing_handler))
    adapter = OllamaJudgeClient(http_client=client)
    judge = LLMJudge(llm_client=adapter)
    decision = judge.evaluate(
        "Inspect logs",
        ToolCall(name="run_sql", args={"query": "SELECT 1"}),
        base_risk=40,
    )
    assert decision.verdict == Verdict.BLOCK
    assert decision.risk_score == 100


def test_env_provider_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "SHEARPIN_JUDGE_PROVIDER",
        "SHEARPIN_JUDGE_OLLAMA_URL",
        "SHEARPIN_JUDGE_BASE_URL",
        "SHEARPIN_JUDGE_API_KEY",
    ):
        monkeypatch.delenv(var, raising=False)

    name, _ = build_judge_client_from_env()
    assert name == "mock"

    monkeypatch.setenv("SHEARPIN_JUDGE_PROVIDER", "ollama")
    name, client = build_judge_client_from_env()
    assert name == "ollama"
    assert isinstance(client, OllamaJudgeClient)

    monkeypatch.setenv("SHEARPIN_JUDGE_PROVIDER", "openai_compatible")
    name, client = build_judge_client_from_env()
    assert name == "openai_compatible"
    assert isinstance(client, OpenAICompatibleJudgeClient)

    monkeypatch.setenv("SHEARPIN_JUDGE_PROVIDER", "unknown_backend")
    with pytest.raises(ValueError):
        build_judge_client_from_env()
