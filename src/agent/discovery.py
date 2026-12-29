from __future__ import annotations

import httpx


def discover_local_models(timeout: float = 0.5) -> list[str]:
    """Best-effort discovery of common local LLM runtimes on localhost."""
    found: list[str] = []

    # Check Ollama default endpoint
    try:
        r = httpx.get("http://127.0.0.1:11434/api/tags", timeout=timeout)
        if r.status_code == 200:
            data = r.json()
            for model in data.get("models", []):
                name = model.get("name")
                if name:
                    found.append(f"ollama:{name}")
    except Exception:
        pass

    # Check LM Studio OpenAI-compatible default endpoint
    try:
        r = httpx.get("http://127.0.0.1:1234/v1/models", timeout=timeout)
        if r.status_code == 200:
            data = r.json()
            for model in data.get("data", []):
                mid = model.get("id")
                if mid:
                    found.append(f"lmstudio:{mid}")
    except Exception:
        pass

    return found
