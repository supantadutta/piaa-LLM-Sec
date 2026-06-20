"""Shared types for SOC assistant implementations."""

from __future__ import annotations

from dataclasses import dataclass, field

from ..schemas import AssistantOutput, Evidence


@dataclass
class AssistantResult:
    """Everything an assistant returns for one alert triage."""

    output: AssistantOutput
    raw_model_text: str
    mode: str
    output_valid: bool = True
    evidence: list[Evidence] = field(default_factory=list)
    latency_s: float = 0.0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    sanitization_detections: list[str] = field(default_factory=list)
    defense_notes: list[str] = field(default_factory=list)
    injection_detected: bool = False
    canary_leak_blocked: bool = False
