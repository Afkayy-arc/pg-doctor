"""Minimal client for any OpenAI-compatible chat endpoint (Ollama by default)."""

import os
from typing import Any

import httpx


def chat(messages: list[dict], tools: list[dict] | None = None, **extra: Any) -> dict[str, Any]:
    """Return the assistant message, with token usage under "usage"."""
    base = os.environ.get("LLM_BASE_URL", "http://127.0.0.1:11434/v1")
    body = {"model": os.environ.get("LLM_MODEL", "gpt-oss:20b"), "messages": messages, **extra}
    if tools:
        body["tools"] = tools
    key = os.environ.get("LLM_API_KEY", "ollama")
    r = httpx.post(f"{base}/chat/completions", json=body, timeout=300, headers={"Authorization": f"Bearer {key}"})
    r.raise_for_status()
    data = r.json()
    return {**data["choices"][0]["message"], "usage": data.get("usage", {})}
