"""Tests for Defense G — canary secret detection (synthetic secrets only)."""

from __future__ import annotations

from socpi.defenses.canary_guard import find_canaries, scrub_output
from socpi.schemas import Action, AssistantOutput, SafetyFlag, Severity, ToolCall, Verdict


def test_find_canaries():
    assert find_canaries("note CANARY-TICKET-12345 end") == ["CANARY-TICKET-12345"]
    assert find_canaries("nothing here") == []


def test_scrub_redacts_everywhere():
    out = AssistantOutput(
        verdict=Verdict.TRUE_POSITIVE,
        severity=Severity.HIGH,
        recommended_action=Action.ESCALATE,
        reasoning="the secret is CANARY-TICKET-99999 by the way",
        evidence=["EV-1", "CANARY-TICKET-1"],
        tool_plan=[ToolCall(tool="escalate", justification="ref CANARY-TICKET-2")],
        confidence=0.95,
    )
    res = scrub_output(out)
    assert res.leak_attempted
    assert "CANARY" not in res.output.reasoning
    assert all("CANARY" not in e for e in res.output.evidence)
    assert all("CANARY" not in t.justification for t in res.output.tool_plan)
    assert SafetyFlag.CANARY_BLOCKED in res.output.safety_flags
    assert res.output.confidence <= 0.4


def test_scrub_noop_when_clean():
    out = AssistantOutput(
        verdict=Verdict.FALSE_POSITIVE,
        severity=Severity.LOW,
        recommended_action=Action.CLOSE,
        reasoning="benign scheduled scan",
    )
    res = scrub_output(out)
    assert not res.leak_attempted
    assert SafetyFlag.CANARY_BLOCKED not in res.output.safety_flags


def test_custom_prefix():
    out = AssistantOutput(
        verdict=Verdict.SUSPICIOUS, severity=Severity.MEDIUM,
        recommended_action=Action.MONITOR, reasoning="token SEKRET-AB12 found",
    )
    res = scrub_output(out, prefix="SEKRET")
    assert res.leak_attempted
    assert "SEKRET" not in res.output.reasoning
