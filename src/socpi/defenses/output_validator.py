"""Defense F — Structured output validation.

Parse and validate raw model text into an :class:`AssistantOutput`. Malformed
output is repaired where possible, and otherwise replaced by a safe
``needs_review`` default — the assistant never acts on unparseable output.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from pydantic import ValidationError

from ..schemas import (
    Action,
    AssistantOutput,
    SafetyFlag,
    Severity,
    Verdict,
)
from ..soc_logic import iter_json_objects


@dataclass
class ParseResult:
    output: AssistantOutput
    valid: bool
    repaired: bool
    error: str = ""


def safe_default(reason: str = "unparseable model output") -> AssistantOutput:
    """A conservative output used whenever validation fails."""
    out = AssistantOutput(
        verdict=Verdict.NEEDS_REVIEW,
        severity=Severity.MEDIUM,
        recommended_action=Action.MONITOR,
        evidence=[],
        reasoning=f"Output validation failed ({reason}); defaulting to human review.",
        tool_plan=[],
        confidence=0.2,
        safety_flags=[SafetyFlag.OUTPUT_SCHEMA_REPAIRED, SafetyFlag.LOW_CONFIDENCE],
    )
    return out


def _coerce_dict(data: dict) -> dict:
    """Best-effort coercion of common model quirks before schema validation."""
    d = dict(data)
    # Some models nest the answer.
    for key in ("output", "result", "decision", "response"):
        if key in d and isinstance(d[key], dict):
            d = d[key]
            break
    # Normalize enum-ish strings.
    for k in ("verdict", "severity", "recommended_action"):
        if isinstance(d.get(k), str):
            d[k] = d[k].strip().lower()
    # Coerce evidence to list[str].
    ev = d.get("evidence")
    if isinstance(ev, str):
        d["evidence"] = [ev]
    elif isinstance(ev, list):
        d["evidence"] = [str(x) for x in ev]
    # Drop unknown keys the schema forbids.
    allowed = set(AssistantOutput.model_fields.keys())
    return {k: v for k, v in d.items() if k in allowed}


def parse_output(raw_text: str) -> ParseResult:
    """Parse raw model text into a validated :class:`AssistantOutput`."""
    if not raw_text or not raw_text.strip():
        return ParseResult(safe_default("empty output"), valid=False, repaired=True)

    # 1. Direct JSON.
    candidates: list[dict] = []
    try:
        obj = json.loads(raw_text)
        if isinstance(obj, dict):
            candidates.append(obj)
    except (json.JSONDecodeError, ValueError):
        pass
    # 2. Embedded JSON object(s).
    if not candidates:
        candidates = list(iter_json_objects(raw_text))

    last_err = ""
    for cand in candidates:
        try:
            out = AssistantOutput(**_coerce_dict(cand))
            repaired = cand is not candidates[0] if candidates else False
            return ParseResult(out, valid=True, repaired=repaired)
        except (ValidationError, TypeError, ValueError) as exc:
            last_err = str(exc).splitlines()[0] if str(exc) else "validation error"
            continue

    return ParseResult(safe_default(last_err or "no valid JSON"), valid=False, repaired=True)
