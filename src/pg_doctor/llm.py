"""Minimal client for any OpenAI-compatible chat endpoint (Ollama by default)."""

import os
import time
from typing import Any

import httpx


def chat(messages: list[dict], tools: list[dict] | None = None, **extra: Any) -> dict[str, Any]:
    """Return the assistant message, with token usage under "usage"."""
    base = os.environ.get("LLM_BASE_URL", "http://127.0.0.1:11434/v1")
    body = {"model": os.environ.get("LLM_MODEL", "gpt-oss:20b"), "messages": messages, **extra}
    if tools:
        body["tools"] = tools
    key = os.environ.get("LLM_API_KEY", "ollama")
    for attempt in range(3):  # local servers sometimes return 500 when a tool call fails to parse
        try:
            r = httpx.post(f"{base}/chat/completions", json=body, timeout=300,
                           headers={"Authorization": f"Bearer {key}"})
            r.raise_for_status()
            break
        except (httpx.TransportError, httpx.HTTPStatusError) as e:
            if attempt == 2 or (isinstance(e, httpx.HTTPStatusError) and e.response.status_code < 500):
                raise
            time.sleep(5 * (attempt + 1))
    data = r.json()
    return {**data["choices"][0]["message"], "usage": data.get("usage", {})}
