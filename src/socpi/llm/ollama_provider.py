"""Ollama provider (local models, no API key required).

Requires a running ``ollama serve`` and a pulled model, e.g.::

    ollama pull llama3.1
    SOCPI_LLM_PROVIDER=ollama SOCPI_LLM_MODEL=llama3.1 python -m socpi run --mode both
"""

from __future__ import annotations

import time
from typing import Any

from ._http import post_json
from .base import LLMProvider, LLMResponse, Message, Usage, estimate_tokens, render_for_chat


class OllamaProvider(LLMProvider):
    name = "ollama"

    def __init__(
        self,
        model: str,
        temperature: float = 0.0,
        base_url: str = "http://localhost:11434",
        **kw: Any,
    ) -> None:
        super().__init__(model=model, temperature=temperature, **kw)
        self.base_url = base_url.rstrip("/")

    def generate(self, messages: list[Message], *, max_tokens: int = 1024) -> LLMResponse:
        system, user = render_for_chat(messages)
        payload = {
            "model": self.model,
            "stream": False,
            "format": "json",
            "options": {"temperature": self.temperature, "num_predict": max_tokens},
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        start = time.perf_counter()
        data = post_json(f"{self.base_url}/api/chat", payload, timeout=120.0)
        latency = time.perf_counter() - start
        text = (data.get("message") or {}).get("content", "")
        usage = Usage(
            prompt_tokens=int(data.get("prompt_eval_count", estimate_tokens(system + user))),
            completion_tokens=int(data.get("eval_count", estimate_tokens(text))),
        )
        return LLMResponse(text=text, model=self.model, usage=usage, latency_s=latency, raw=data)
