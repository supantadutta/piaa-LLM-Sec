"""SOC assistant implementations: the vulnerable baseline and the defended mode."""

from __future__ import annotations

from ..llm.base import LLMProvider
from .base import AssistantResult
from .defended_assistant import DefendedAssistant, DefenseConfig
from .vulnerable_assistant import VulnerableAssistant


def get_assistant(mode: str, provider: LLMProvider, canary_prefix: str = "CANARY"):
    """Return an assistant instance for ``mode`` ('vulnerable' | 'defended')."""
    mode = (mode or "").lower().strip()
    if mode == "vulnerable":
        return VulnerableAssistant(provider)
    if mode == "defended":
        return DefendedAssistant(provider, canary_prefix=canary_prefix)
    raise ValueError(f"Unknown assistant mode: {mode!r}")


__all__ = [
    "AssistantResult",
    "VulnerableAssistant",
    "DefendedAssistant",
    "DefenseConfig",
    "get_assistant",
]
