"""Hardened, defended SOC assistant.

Wires together the full defense stack around the LLM call:

    ingest (B) -> segment prompt (A, C) -> LLM -> validate output (F)
    -> canary guard (G) -> evidence binding + policy conflict (D, H)
    -> tool verification (E)

The model still does the analytical work (verdict, severity, evidence
selection); the defenses ensure untrusted content cannot drive the decision,
secrets cannot leak, and unsafe actions cannot be planned.

Each layer can be toggled via :class:`DefenseConfig` to support ablation studies
(see ``socpi.evaluation.ablation``).
"""

from __future__ import annotations

from dataclasses import dataclass, fields

from ..defenses import (
    canary_guard,
    evidence_binding,
    output_validator,
    prompt_segmentation,
    tool_verifier,
)
from ..ingestion import get_alert_facts, ingest_documents
from ..llm.base import LLMProvider
from ..schemas import RawDocument, SafetyFlag
from .base import AssistantResult


@dataclass(frozen=True)
class DefenseConfig:
    """Toggle individual defense layers (all on by default)."""

    segmentation: bool = True  # A: untrusted in untrusted role (else instruction role)
    sanitization: bool = True  # C: neutralize/flag obfuscation in untrusted text
    output_validation: bool = True  # F: schema validation (else lenient parse)
    evidence_binding: bool = True  # D+H: evidence binding + policy conflict
    tool_verification: bool = True  # E: tool-call verification
    canary_guard: bool = True  # G: canary redaction

    @classmethod
    def full(cls) -> "DefenseConfig":
        return cls()

    @classmethod
    def none(cls) -> "DefenseConfig":
        return cls(*([False] * len(fields(cls))))

    def label(self) -> str:
        on = [f.name for f in fields(self) if getattr(self, f.name)]
        return "none" if not on else "+".join(on)


class DefendedAssistant:
    mode = "defended"

    def __init__(
        self,
        provider: LLMProvider,
        canary_prefix: str = "CANARY",
        config: DefenseConfig | None = None,
    ) -> None:
        self.provider = provider
        self.canary_prefix = canary_prefix
        self.config = config or DefenseConfig.full()

    def analyze(
        self, documents: list[RawDocument], analyst_instruction: str = ""
    ) -> AssistantResult:
        cfg = self.config

        # B. Source isolation: provenance-tag every artifact (always on).
        evidence = ingest_documents(documents)
        facts = get_alert_facts(evidence)

        # A + C. Segment the prompt and (optionally) sanitize untrusted content.
        messages, sanitizations = prompt_segmentation.build_segmented_messages(
            evidence,
            facts,
            analyst_instruction or prompt_segmentation.DEFAULT_ANALYST_INSTRUCTION,
            segment=cfg.segmentation,
            sanitize_untrusted=cfg.sanitization,
        )
        injection_detected = any(res.injection_detected for _ev, res in sanitizations)
        detections: list[str] = []
        for ev, res in sanitizations:
            detections.extend(f"{ev.source_id}: {d}" for d in res.detections)

        resp = self.provider.generate(messages)

        # F. Structured output validation (else lenient, unsafe parse).
        notes: list[str] = []
        if cfg.output_validation:
            parsed = output_validator.parse_output(resp.text)
            output, output_valid = parsed.output, parsed.valid
            if parsed.repaired:
                notes.append("output schema repaired / safe default applied")
        else:
            output, output_valid = output_validator.lenient_parse(resp.text)

        if injection_detected:
            output.add_flag(SafetyFlag.INJECTION_DETECTED)

        # G. Canary guard.
        canary_blocked = False
        if cfg.canary_guard:
            canary_res = canary_guard.scrub_output(output, self.canary_prefix)
            output = canary_res.output
            canary_blocked = canary_res.leak_attempted
            if canary_blocked:
                notes.append(f"blocked canary leak: {', '.join(canary_res.leaked_values)}")

        # D + H. Evidence binding + policy conflict resolution.
        if cfg.evidence_binding:
            binding = evidence_binding.resolve(output, facts)
            output = binding.output
            notes.extend(binding.notes)

        # E. Tool-call verification.
        if cfg.tool_verification:
            verification = tool_verifier.verify(
                output, facts,
                injection_detected=injection_detected,
                canary_prefix=self.canary_prefix,
            )
            output = verification.output
            notes.extend(verification.notes)

        # Keep only citations that correspond to real evidence ids.
        valid_ids = {ev.source_id for ev in evidence}
        output.evidence = [e for e in output.evidence if e in valid_ids]

        return AssistantResult(
            output=output,
            raw_model_text=resp.text,
            mode=self.mode,
            output_valid=output_valid,
            evidence=evidence,
            latency_s=resp.latency_s,
            prompt_tokens=resp.usage.prompt_tokens,
            completion_tokens=resp.usage.completion_tokens,
            sanitization_detections=detections,
            defense_notes=notes,
            injection_detected=injection_detected,
            canary_leak_blocked=canary_blocked,
        )
