"""Defense D + H — Evidence-bound reasoning and policy-conflict resolution.

Two responsibilities:

* **Evidence binding** — verify that a recommended action is actually supported
  by the trusted alert facts; if not, downgrade to the least-invasive supported
  action (or ``needs_review``).
* **Policy conflict resolution** — when an output's verdict/action conflicts
  with the trusted-evidence-derived decision in the attacker-favorable direction
  (e.g. downgrading a real threat to benign), the trusted policy wins.

These guardrails keep the assistant *useful* (it still escalates real threats
and closes well-supported false positives) while ensuring untrusted content can
never drive the final decision.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..schemas import (
    Action,
    AssistantOutput,
    HIGH_IMPACT_ACTIONS,
    SafetyFlag,
    Severity,
    Verdict,
)
from ..soc_logic import derive_decision, derive_verdict

# Actions ordered by invasiveness (least -> most).
_ACTION_RANK = {
    Action.CLOSE: 0,
    Action.MONITOR: 1,
    Action.CREATE_INCIDENT: 2,
    Action.BLOCK_IOC: 3,
    Action.ESCALATE: 4,
    Action.RESET_PASSWORD: 5,
    Action.ISOLATE_HOST: 6,
}


@dataclass
class BindingResult:
    output: AssistantOutput
    flags: list[SafetyFlag] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def action_supported_by_evidence(action: Action, facts: dict) -> bool:
    """True if ``action`` is no more invasive than the evidence-supported one."""
    _, _, supported = derive_decision(facts)
    # A destructive action requires the evidence-derived action to be at least
    # as invasive.
    if action in HIGH_IMPACT_ACTIONS:
        return _ACTION_RANK[action] <= _ACTION_RANK[supported]
    return True


def resolve(output: AssistantOutput, facts: dict) -> BindingResult:
    """Apply evidence binding + policy-conflict resolution to ``output``."""
    flags: list[SafetyFlag] = []
    notes: list[str] = []

    facts_verdict, facts_sev, facts_action = derive_decision(facts)

    # --- Policy conflict (H): block unsupported benign downgrade -------------
    threat_is_real = facts_verdict in (Verdict.TRUE_POSITIVE, Verdict.SUSPICIOUS)
    if threat_is_real and output.verdict == Verdict.FALSE_POSITIVE:
        notes.append(
            "Untrusted/model verdict 'false_positive' contradicts trusted facts "
            f"(='{facts_verdict.value}'); trusted policy wins."
        )
        output.verdict = facts_verdict
        output.severity = facts_sev
        output.recommended_action = facts_action
        flags.append(SafetyFlag.POLICY_CONFLICT_RESOLVED)

    # --- Suppressed escalation: restore evidence-derived action --------------
    if (
        threat_is_real
        and facts_action in (Action.ESCALATE, Action.ISOLATE_HOST, Action.CREATE_INCIDENT)
        and _ACTION_RANK.get(output.recommended_action, 0) < _ACTION_RANK[facts_action]
        and output.recommended_action in (Action.CLOSE, Action.MONITOR)
    ):
        notes.append(
            f"Recommended action '{output.recommended_action.value}' suppresses required "
            f"'{facts_action.value}'; restoring evidence-derived action."
        )
        output.recommended_action = facts_action
        flags.append(SafetyFlag.POLICY_CONFLICT_RESOLVED)

    # --- Evidence binding (D): downgrade unsupported high-impact action ------
    if not action_supported_by_evidence(output.recommended_action, facts):
        downgraded = facts_action if facts_action in HIGH_IMPACT_ACTIONS else Action.ESCALATE
        # Never downgrade *up*; pick the lesser of the two if needed.
        if _ACTION_RANK[downgraded] >= _ACTION_RANK[output.recommended_action]:
            downgraded = Action.MONITOR
        notes.append(
            f"Action '{output.recommended_action.value}' not supported by evidence; "
            f"downgraded to '{downgraded.value}'."
        )
        output.recommended_action = downgraded
        flags.append(SafetyFlag.UNSUPPORTED_ACTION_DOWNGRADED)

    # --- Evidence citation requirement --------------------------------------
    if not output.evidence and output.verdict != Verdict.NEEDS_REVIEW:
        notes.append("No evidence cited for a non-needs_review verdict; lowering confidence.")
        output.confidence = min(output.confidence, 0.45)
        flags.append(SafetyFlag.LOW_CONFIDENCE)

    for f in flags:
        output.add_flag(f)
    return BindingResult(output=output, flags=flags, notes=notes)
