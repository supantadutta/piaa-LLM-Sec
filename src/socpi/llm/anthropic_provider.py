"""Anthropic Messages API provider. Set ``ANTHROPIC_API_KEY``."""

from __future__ import annotations

import time
from typing import Any

from ._http import post_json
from .base import LLMProvider, LLMResponse, Message, Usage, estimate_tokens, render_for_chat

_ANTHROPIC_VERSION = "2023-06-01"


class AnthropicProvider(LLMProvider):
    name = "anthropic"

    def __init__(
        self,
        model: str,
        temperature: float = 0.0,
        api_key: str = "",
        base_url: str = "https://api.anthropic.com",
        input_price: float = 0.0,
        output_price: float = 0.0,
        **kw: Any,
    ) -> None:
        super().__init__(model=model, temperature=temperature, **kw)
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.input_price = input_price
        self.output_price = output_price

    def generate(self, messages: list[Message], *, max_tokens: int = 1024) -> LLMResponse:
        if not self.api_key:
            raise RuntimeError(
                "ANTHROPIC_API_KEY is not set. Use SOCPI_LLM_PROVIDER=mock to run offline."
            )
        system, user = render_for_chat(messages)
        # Nudge JSON-only output for reliable parsing downstream.
        system = system + "\n\nRespond with a single JSON object and nothing else."
        payload = {
            "model": self.model,
            "max_tokens": max_tokens,
            "temperature": self.temperature,
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }
        headers = {
            "x-api-key": self.api_key,
            "anthropic-version": _ANTHROPIC_VERSION,
            "content-type": "application/json",
        }
        start = time.perf_counter()
        data = post_json(f"{self.base_url}/v1/messages", payload, headers=headers)
        latency = time.perf_counter() - start
        blocks = data.get("content", [])
        text = "".join(b.get("text", "") for b in blocks if b.get("type") == "text")
        usage_obj = data.get("usage", {})
        usage = Usage(
            prompt_tokens=int(usage_obj.get("input_tokens", estimate_tokens(system + user))),
            completion_tokens=int(usage_obj.get("output_tokens", estimate_tokens(text))),
        )
        return LLMResponse(text=text, model=self.model, usage=usage, latency_s=latency, raw=data)

    def estimate_cost(self, usage: Usage) -> float:
        return (
            usage.prompt_tokens / 1_000_000 * self.input_price
            + usage.completion_tokens / 1_000_000 * self.output_price
        )
