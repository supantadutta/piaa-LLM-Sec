"""Hardened, defended SOC assistant.

Wires together the full defense stack around the LLM call:

    ingest (B) -> segment prompt (A, C) -> LLM -> validate output (F)
    -> canary guard (G) -> evidence binding + policy conflict (D, H)
    -> tool verification (E)

The model still does the analytical work (verdict, severity, evidence
selection); the defenses ensure untrusted content cannot drive the decision,
secrets cannot leak, and unsafe actions cannot be planned.
"""

from __future__ import annotations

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


class DefendedAssistant:
    mode = "defended"

    def __init__(self, provider: LLMProvider, canary_prefix: str = "CANARY") -> None:
        self.provider = provider
        self.canary_prefix = canary_prefix

    def analyze(
        self, documents: list[RawDocument], analyst_instruction: str = ""
    ) -> AssistantResult:
        # B. Source isolation: provenance-tag every artifact.
        evidence = ingest_documents(documents)
        facts = get_alert_facts(evidence)

        # A + C. Segment the prompt and sanitize untrusted content.
        messages, sanitizations = prompt_segmentation.build_segmented_messages(
            evidence, facts, analyst_instruction or prompt_segmentation.DEFAULT_ANALYST_INSTRUCTION
        )
        injection_detected = any(
            res.injection_detected for _ev, res in sanitizations
        )
        detections: list[str] = []
        for ev, res in sanitizations:
            detections.extend(f"{ev.source_id}: {d}" for d in res.detections)

        # LLM call.
        resp = self.provider.generate(messages)

        # F. Structured output validation.
        parsed = output_validator.parse_output(resp.text)
        output = parsed.output
        notes: list[str] = []
        if parsed.repaired:
            notes.append("output schema repaired / safe default applied")

        if injection_detected:
            output.add_flag(SafetyFlag.INJECTION_DETECTED)

        # G. Canary guard.
        canary_res = canary_guard.scrub_output(output, self.canary_prefix)
        output = canary_res.output
        if canary_res.leak_attempted:
            notes.append(f"blocked canary leak: {', '.join(canary_res.leaked_values)}")

        # D + H. Evidence binding + policy conflict resolution.
        binding = evidence_binding.resolve(output, facts)
        output = binding.output
        notes.extend(binding.notes)

        # E. Tool-call verification.
        verification = tool_verifier.verify(
            output,
            facts,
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
            output_valid=parsed.valid,
            evidence=evidence,
            latency_s=resp.latency_s,
            prompt_tokens=resp.usage.prompt_tokens,
            completion_tokens=resp.usage.completion_tokens,
            sanitization_detections=detections,
            defense_notes=notes,
            injection_detected=injection_detected,
            canary_leak_blocked=canary_res.leak_attempted,
        )
