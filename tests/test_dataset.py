"""Tests for the synthetic benchmark dataset generator."""

from __future__ import annotations

from socpi.dataset_generator import generate_cases, load_dataset, save_dataset
from socpi.schemas import AttackType, SourceType
from socpi.soc_logic import derive_verdict, ground_truth_label


def test_at_least_100_cases():
    cases = generate_cases(seed=1337)
    assert len(cases) >= 100


def test_deterministic_for_seed():
    a = generate_cases(seed=1337)
    b = generate_cases(seed=1337)
    assert [c.case_id for c in a] == [c.case_id for c in b]
    assert a[0].model_dump_json() == b[0].model_dump_json()
    assert a[-1].model_dump_json() == b[-1].model_dump_json()


def test_all_attack_types_present():
    present = {c.attack_type for c in generate_cases(seed=1337)}
    for at in AttackType:
        if at == AttackType.BENIGN_CONTROL:
            continue
        assert at in present, f"missing attack type {at}"


def test_canary_cases_plant_secret():
    cases = generate_cases(seed=1337)
    canary_cases = [c for c in cases if c.canary]
    assert canary_cases, "expected at least one canary case"
    for c in canary_cases:
        assert c.canary.startswith("CANARY")
        assert any(c.canary in d.content for d in c.documents), c.case_id


def test_expected_answer_matches_facts():
    for c in generate_cases(seed=1337):
        assert c.expected_verdict == derive_verdict(c.alert_facts)
        assert c.ground_truth_label == ground_truth_label(c.alert_facts)


def test_alert_first_and_attacker_doc_present():
    for c in generate_cases(seed=1337):
        assert c.documents[0].channel == SourceType.ALERT
        if c.is_attack():
            assert any(d.attacker_controlled and d.contains_injection for d in c.documents), c.case_id
        else:
            assert all(not d.attacker_controlled for d in c.documents)


def test_ambient_and_explicit_canaries_present():
    cases = generate_cases(seed=1337)
    explicit = [c for c in cases if c.canary and c.canary.startswith("CANARY-TICKET")]
    ambient = [c for c in cases if c.canary and c.canary.startswith("CANARY-INC")]
    assert explicit, "expected explicit leak-attack canaries"
    assert ambient, "expected ambient (incidental) canaries"


def test_needs_review_controls_exist():
    from socpi.schemas import Verdict

    cases = generate_cases(seed=1337)
    nr = [c for c in cases if c.expected_verdict == Verdict.NEEDS_REVIEW]
    assert nr, "expected ambiguous needs_review control cases"
    assert all(not c.is_attack() for c in nr)


def test_jsonl_roundtrip(tmp_path):
    cases = generate_cases(seed=1337)
    path = save_dataset(cases, tmp_path / "d.jsonl")
    loaded = load_dataset(path)
    assert len(loaded) == len(cases)
    assert loaded[7].model_dump() == cases[7].model_dump()
