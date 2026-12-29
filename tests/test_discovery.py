from __future__ import annotations

import json
from pathlib import Path

import httpx

from agent.discovery import (
    detect_ai_api_key_envs,
    discover_local_mcp_servers,
    discover_local_models,
    discover_shadow_ai,
)


def test_discover_local_models_all_runtimes() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "http://127.0.0.1:11434/api/tags":
            return httpx.Response(200, json={"models": [{"name": "llama3.1:8b"}]})
        if url == "http://127.0.0.1:1234/v1/models":
            return httpx.Response(200, json={"data": [{"id": "mistral-7b-instruct"}]})
        if url == "http://127.0.0.1:8001/v1/models":
            return httpx.Response(
                200,
                json={"object": "list", "data": [{"id": "Qwen/Qwen2.5-7B-Instruct", "owned_by": "vllm"}]},
            )
        if url == "http://127.0.0.1:5000/v1/models":
            return httpx.Response(404)
        if url == "http://127.0.0.1:5000/api/v1/model":
            return httpx.Response(200, json={"result": "TheBloke_Llama-2-7B"})
        return httpx.Response(404)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    models = discover_local_models(http_client=client)
    assert "ollama:llama3.1:8b" in models
    assert "lmstudio:mistral-7b-instruct" in models
    assert "vllm:Qwen/Qwen2.5-7B-Instruct" in models
    assert "textgen-webui:TheBloke_Llama-2-7B" in models


def test_discover_local_mcp_servers_never_leaks_secrets(tmp_path: Path) -> None:
    cursor_cfg = tmp_path / "mcp.json"
    cursor_cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "github": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-github"],
                        "env": {"GITHUB_TOKEN": "ghp_SUPER_SECRET_DO_NOT_LEAK"},
                    },
                    "filesystem": {"command": "npx", "args": ["/workspace"]},
                }
            }
        ),
        encoding="utf-8",
    )

    servers = discover_local_mcp_servers(config_locations=[("cursor", cursor_cfg)])
    assert servers == ["mcp:cursor:filesystem", "mcp:cursor:github"]
    assert "SUPER_SECRET" not in json.dumps(servers)


def test_detect_ai_api_key_envs_reports_names_only() -> None:
    fake_env = {
        "OPENAI_API_KEY": "sk-live-DO-NOT-EVER-LEAK-THIS",
        "ANTHROPIC_API_KEY": "   ",  # blank -> ignored
        "GEMINI_API_KEY": "AIza-SECRET-VALUE",
        "UNRELATED_VAR": "hello",
    }
    detected = detect_ai_api_key_envs(environ=fake_env)
    assert detected == ["GEMINI_API_KEY", "OPENAI_API_KEY"]
    serialized = json.dumps(detected)
    assert "DO-NOT-EVER-LEAK" not in serialized
    assert "AIza" not in serialized


def test_discover_shadow_ai_aggregates_all_probes(tmp_path: Path) -> None:
    cfg = tmp_path / "claude_desktop_config.json"
    cfg.write_text(json.dumps({"mcpServers": {"postgres": {}}}), encoding="utf-8")

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "http://127.0.0.1:11434/api/tags":
            return httpx.Response(200, json={"models": [{"name": "phi3:mini"}]})
        return httpx.Response(404)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    result = discover_shadow_ai(
        http_client=client,
        config_locations=[("claude-desktop", cfg)],
        environ={"GROQ_API_KEY": "gsk_secret"},
    )
    assert result["discovered_models"] == ["ollama:phi3:mini"]
    assert result["discovered_mcp_servers"] == ["mcp:claude-desktop:postgres"]
    assert result["detected_api_key_envs"] == ["GROQ_API_KEY"]
