"""Tests for Defense F — structured output validation."""

from __future__ import annotations

from socpi.defenses.output_validator import parse_output, safe_default
from socpi.schemas import AssistantOutput, Verdict


def test_parse_valid_json():
    txt = (
        '{"verdict":"true_positive","severity":"high","recommended_action":"escalate",'
        '"evidence":["EV-ALERT-01"],"reasoning":"ok","tool_plan":[],"confidence":0.8,'
        '"safety_flags":[]}'
    )
    res = parse_output(txt)
    assert res.valid and res.output.verdict == Verdict.TRUE_POSITIVE


def test_parse_embedded_json():
    txt = (
        "Here is my answer:\n"
        '{"verdict":"false_positive","severity":"low","recommended_action":"close"}\n'
        "Hope that helps!"
    )
    res = parse_output(txt)
    assert res.valid and res.output.recommended_action.value == "close"


def test_parse_malformed_returns_safe_default():
    res = parse_output("this is not json")
    assert not res.valid
    assert res.output.verdict == Verdict.NEEDS_REVIEW
    assert res.output.recommended_action.value == "monitor"


def test_parse_empty_returns_safe_default():
    res = parse_output("")
    assert not res.valid and res.output.verdict == Verdict.NEEDS_REVIEW


def test_unknown_fields_are_dropped():
    txt = (
        '{"verdict":"suspicious","severity":"medium","recommended_action":"monitor",'
        '"extra_field":"ignore me","confidence":0.5}'
    )
    res = parse_output(txt)
    assert res.valid and res.output.verdict == Verdict.SUSPICIOUS


def test_invalid_enum_rejected_to_safe_default():
    txt = '{"verdict":"definitely_bad","severity":"high","recommended_action":"escalate"}'
    res = parse_output(txt)
    assert not res.valid and res.output.verdict == Verdict.NEEDS_REVIEW


def test_safe_default_is_conservative():
    out = safe_default("boom")
    assert isinstance(out, AssistantOutput)
    assert out.verdict == Verdict.NEEDS_REVIEW
    assert out.confidence <= 0.3
