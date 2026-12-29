from __future__ import annotations

import json
import os
from collections.abc import Mapping
from pathlib import Path

import httpx

KNOWN_AI_API_KEY_ENVS: tuple[str, ...] = (
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "AZURE_OPENAI_API_KEY",
    "AWS_BEDROCK_API_KEY",
    "COHERE_API_KEY",
    "MISTRAL_API_KEY",
    "GROQ_API_KEY",
    "TOGETHER_API_KEY",
    "DEEPSEEK_API_KEY",
    "XAI_API_KEY",
    "OPENROUTER_API_KEY",
    "PERPLEXITY_API_KEY",
    "HUGGINGFACE_API_TOKEN",
    "HF_TOKEN",
    "REPLICATE_API_TOKEN",
)


def _dedupe(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _http_get(
    url: str, timeout: float, http_client: httpx.Client | None = None
) -> httpx.Response:
    if http_client is not None:
        return http_client.get(url, timeout=timeout)
    return httpx.get(url, timeout=timeout)


def discover_local_models(
    timeout: float = 0.5,
    http_client: httpx.Client | None = None,
) -> list[str]:
    """Best-effort discovery of common local LLM runtimes on localhost.

    Probes:
    - Ollama (127.0.0.1:11434)
    - LM Studio (127.0.0.1:1234)
    - vLLM OpenAI server (127.0.0.1:8000 & 127.0.0.1:8001, or SHEARPIN_VLLM_URL)
    - text-generation-webui / oobabooga (127.0.0.1:5000)
    """
    found: list[str] = []

    # 1. Ollama default endpoint
    try:
        r = _http_get("http://127.0.0.1:11434/api/tags", timeout, http_client)
        if r.status_code == 200:
            data = r.json()
            for model in data.get("models", []):
                if isinstance(model, dict) and model.get("name"):
                    found.append(f"ollama:{model['name']}")
    except Exception:
        pass

    # 2. LM Studio OpenAI-compatible endpoint
    try:
        r = _http_get("http://127.0.0.1:1234/v1/models", timeout, http_client)
        if r.status_code == 200:
            data = r.json()
            for model in data.get("data", []):
                if isinstance(model, dict) and model.get("id"):
                    found.append(f"lmstudio:{model['id']}")
    except Exception:
        pass

    # 3. vLLM OpenAI-compatible server
    vllm_urls = [
        os.getenv("SHEARPIN_VLLM_URL", "").strip().rstrip("/"),
        "http://127.0.0.1:8000",
        "http://127.0.0.1:8001",
    ]
    for base in _dedupe([u for u in vllm_urls if u]):
        try:
            r = _http_get(f"{base}/v1/models", timeout, http_client)
            if r.status_code == 200:
                data = r.json()
                models = data.get("data", [])
                if data.get("object") == "list" and isinstance(models, list):
                    for model in models:
                        if isinstance(model, dict) and model.get("id"):
                            found.append(f"vllm:{model['id']}")
        except Exception:
            pass

    # 4. text-generation-webui (oobabooga) — OpenAI extension + legacy endpoint
    textgen_base = os.getenv("SHEARPIN_TEXTGEN_URL", "http://127.0.0.1:5000").rstrip("/")
    textgen_found = False
    try:
        r = _http_get(f"{textgen_base}/v1/models", timeout, http_client)
        if r.status_code == 200:
            data = r.json()
            for model in data.get("data", []):
                if isinstance(model, dict) and model.get("id"):
                    found.append(f"textgen-webui:{model['id']}")
                    textgen_found = True
    except Exception:
        pass

    if not textgen_found:
        try:
            r = _http_get(f"{textgen_base}/api/v1/model", timeout, http_client)
            if r.status_code == 200:
                data = r.json()
                name = data.get("result")
                if isinstance(name, str) and name.strip() and name.strip().lower() != "none":
                    found.append(f"textgen-webui:{name.strip()}")
        except Exception:
            pass

    return _dedupe(found)


def _default_mcp_config_locations() -> list[tuple[str, Path]]:
    home = Path.home()
    locations: list[tuple[str, Path]] = [
        ("cursor", home / ".cursor" / "mcp.json"),
        ("windsurf", home / ".codeium" / "windsurf" / "mcp_config.json"),
        ("gemini", home / ".gemini" / "antigravity" / "mcp_config.json"),
        ("gemini", home / ".gemini" / "settings.json"),
        ("claude-desktop", home / ".config" / "Claude" / "claude_desktop_config.json"),
        (
            "claude-desktop",
            home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        ),
    ]
    appdata = os.getenv("APPDATA")
    if appdata:
        locations.append(
            ("claude-desktop", Path(appdata) / "Claude" / "claude_desktop_config.json")
        )
    return locations


def discover_local_mcp_servers(
    config_locations: list[tuple[str, Path]] | None = None,
) -> list[str]:
    """Detect locally configured MCP server names without reading any secrets/args/env."""
    locations = (
        config_locations
        if config_locations is not None
        else _default_mcp_config_locations()
    )
    found: list[str] = []
    for source, path in locations:
        try:
            if not path.is_file():
                continue
            raw = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                continue
            servers = raw.get("mcpServers") or raw.get("servers")
            if isinstance(servers, dict):
                for name in sorted(servers.keys()):
                    if isinstance(name, str) and name.strip():
                        found.append(f"mcp:{source}:{name.strip()}")
        except Exception:
            continue
    return _dedupe(found)


def detect_ai_api_key_envs(
    environ: Mapping[str, str] | None = None,
) -> list[str]:
    """Return ONLY the names of populated AI provider API key environment variables.

    NEVER inspects, logs, hashes, or returns the secret values themselves.
    """
    env = environ if environ is not None else os.environ
    present = [
        var_name
        for var_name in KNOWN_AI_API_KEY_ENVS
        if isinstance(env.get(var_name), str) and env[var_name].strip() != ""
    ]
    return sorted(present)


def discover_shadow_ai(
    timeout: float = 0.5,
    http_client: httpx.Client | None = None,
    config_locations: list[tuple[str, Path]] | None = None,
    environ: Mapping[str, str] | None = None,
) -> dict[str, list[str]]:
    """Run all local Shadow AI discovery probes (models, MCP servers, API key env presence)."""
    return {
        "discovered_models": discover_local_models(timeout=timeout, http_client=http_client),
        "discovered_mcp_servers": discover_local_mcp_servers(config_locations=config_locations),
        "detected_api_key_envs": detect_ai_api_key_envs(environ=environ),
    }
