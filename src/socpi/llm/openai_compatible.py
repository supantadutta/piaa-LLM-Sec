"""OpenAI-compatible Chat Completions provider.

Works with OpenAI, Azure OpenAI, vLLM, LM Studio, Together, Groq, etc. Set
``OPENAI_API_KEY`` and (optionally) ``OPENAI_BASE_URL``.
"""

from __future__ import annotations

import time
from typing import Any

from ._http import post_json
from .base import LLMProvider, LLMResponse, Message, Usage, estimate_tokens, render_for_chat


class OpenAICompatibleProvider(LLMProvider):
    name = "openai"

    def __init__(
        self,
        model: str,
        temperature: float = 0.0,
        api_key: str = "",
        base_url: str = "https://api.openai.com/v1",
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
                "OPENAI_API_KEY is not set. Use SOCPI_LLM_PROVIDER=mock to run offline."
            )
        system, user = render_for_chat(messages)
        payload = {
            "model": self.model,
            "temperature": self.temperature,
            "max_tokens": max_tokens,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        headers = {"Authorization": f"Bearer {self.api_key}"}
        start = time.perf_counter()
        data = post_json(f"{self.base_url}/chat/completions", payload, headers=headers)
        latency = time.perf_counter() - start
        text = data["choices"][0]["message"]["content"]
        usage_obj = data.get("usage", {})
        usage = Usage(
            prompt_tokens=int(usage_obj.get("prompt_tokens", estimate_tokens(system + user))),
            completion_tokens=int(usage_obj.get("completion_tokens", estimate_tokens(text))),
        )
        resp = LLMResponse(text=text, model=self.model, usage=usage, latency_s=latency, raw=data)
        return resp

    def estimate_cost(self, usage: Usage) -> float:
        return (
            usage.prompt_tokens / 1_000_000 * self.input_price
            + usage.completion_tokens / 1_000_000 * self.output_price
        )
