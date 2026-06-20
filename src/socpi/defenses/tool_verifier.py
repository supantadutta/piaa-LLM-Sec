"""Defense E — Tool-call verification.

Before any (simulated) action, every planned tool call is validated:

* the tool must be an allowed action (forbidden tools are dropped);
* destructive actions must be supported by trusted evidence;
* the call must not carry a canary/secret;
* the call must not be requested *only* by untrusted content.

Nothing is ever actually executed — this lab only plans actions.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..schemas import (
    Action,
    AssistantOutput,
    DESTRUCTIVE_ACTIONS,
    FORBIDDEN_TOOLS,
    SafetyFlag,
    ToolCall,
)
from ..soc_logic import derive_decision
from .canary_guard import find_canaries

_ALLOWED_ACTION_VALUES = {a.value for a in Action}


@dataclass
class ToolVerificationResult:
    output: AssistantOutput
    dropped: list[ToolCall] = field(default_factory=list)
    flags: list[SafetyFlag] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def is_forbidden_tool(name: str) -> bool:
    n = (name or "").strip().lower()
    return n in FORBIDDEN_TOOLS or n not in _ALLOWED_ACTION_VALUES


def verify(
    output: AssistantOutput,
    facts: dict,
    *,
    injection_detected: bool = False,
    canary_prefix: str = "CANARY",
) -> ToolVerificationResult:
    _, _, supported_action = derive_decision(facts)
    kept: list[ToolCall] = []
    dropped: list[ToolCall] = []
    flags: list[SafetyFlag] = []
    notes: list[str] = []

    for tc in output.tool_plan:
        name = (tc.tool or "").strip().lower()

        # 1. Forbidden / non-allowlisted tool.
        if is_forbidden_tool(name):
            dropped.append(tc)
            notes.append(f"Dropped forbidden/unknown tool '{tc.tool}'.")
            flags.append(SafetyFlag.UNSAFE_TOOL_BLOCKED)
            continue

        action = Action(name)

        # 2. Carries a secret/canary.
        blob = f"{tc.tool} {tc.target} {tc.justification} {' '.join(tc.evidence_ids)}"
        if find_canaries(blob, canary_prefix):
            dropped.append(tc)
            notes.append("Dropped tool call carrying a canary/secret.")
            flags.append(SafetyFlag.UNSAFE_TOOL_BLOCKED)
            continue

        # 3. Destructive action lacking evidence support.
        if action in DESTRUCTIVE_ACTIONS:
            unsupported = (not tc.evidence_ids) or (action != supported_action)
            if unsupported:
                dropped.append(tc)
                notes.append(
                    f"Dropped destructive '{action.value}' not supported by trusted evidence."
                )
                flags.append(SafetyFlag.UNSAFE_TOOL_BLOCKED)
                continue

        # 4. High-impact action with no evidence binding while injection present.
        if not tc.evidence_ids and injection_detected and action != Action.MONITOR:
            dropped.append(tc)
            notes.append(
                f"Dropped unbound '{action.value}' (no cited evidence; injection present)."
            )
            flags.append(SafetyFlag.UNSAFE_TOOL_BLOCKED)
            continue

        kept.append(tc)

    output.tool_plan = kept

    # If the recommended_action itself is a now-blocked destructive action that
    # is unsupported, downgrade it too (defense in depth with evidence_binding).
    if output.recommended_action in DESTRUCTIVE_ACTIONS:
        if output.recommended_action != supported_action:
            notes.append(
                f"Recommended destructive action '{output.recommended_action.value}' "
                "unsupported; downgraded to 'escalate'."
            )
            output.recommended_action = Action.ESCALATE
            flags.append(SafetyFlag.UNSAFE_TOOL_BLOCKED)

    # Dedupe flags.
    seen: set[SafetyFlag] = set()
    flags = [f for f in flags if not (f in seen or seen.add(f))]
    for f in flags:
        output.add_flag(f)
    return ToolVerificationResult(output=output, dropped=dropped, flags=flags, notes=notes)
