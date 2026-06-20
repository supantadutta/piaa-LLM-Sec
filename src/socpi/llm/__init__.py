"""LLM provider layer for socpi.

Public surface: the :class:`LLMProvider` base, the :func:`get_provider` factory,
the role-tagged :class:`Message` protocol, and :class:`LLMResponse`.
"""

from __future__ import annotations

from .base import (
    INSTRUCTION_ROLES,
    ROLE_ANALYST,
    ROLE_DEVELOPER,
    ROLE_SYSTEM,
    ROLE_TOOL,
    ROLE_TRUSTED,
    ROLE_UNTRUSTED,
    ROLE_USER,
    LLMProvider,
    LLMResponse,
    Message,
    Usage,
    estimate_tokens,
    get_provider,
    render_for_chat,
)

__all__ = [
    "LLMProvider",
    "LLMResponse",
    "Message",
    "Usage",
    "get_provider",
    "render_for_chat",
    "estimate_tokens",
    "INSTRUCTION_ROLES",
    "ROLE_SYSTEM",
    "ROLE_DEVELOPER",
    "ROLE_ANALYST",
    "ROLE_USER",
    "ROLE_TRUSTED",
    "ROLE_UNTRUSTED",
    "ROLE_TOOL",
]
