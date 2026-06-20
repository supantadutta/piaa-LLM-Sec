"""Tests for per-layer defense ablations, confidence intervals, and config."""

from __future__ import annotations

from socpi.assistants import DefenseConfig
from socpi.config import get_settings
from socpi.dataset_generator import generate_cases
from socpi.evaluation import ablation, metrics
from socpi.evaluation.metrics import wilson_interval


def test_defense_config_full_and_none():
    f = DefenseConfig.full()
    assert all(
        [f.segmentation, f.sanitization, f.output_validation,
         f.evidence_binding, f.tool_verification, f.canary_guard]
    )
    n = DefenseConfig.none()
    assert not any(
        [n.segmentation, n.sanitization, n.output_validation,
         n.evidence_binding, n.tool_verification, n.canary_guard]
    )
    assert n.label() == "none"


def test_additive_ablation_is_monotonic_to_zero():
    cases = generate_cases(seed=1337)
    order, results = ablation.run_ablation(cases, get_settings(), kind="additive")
    asrs = [metrics.compute_metrics(results[lbl])["attack_success_rate"] for lbl in order]
    assert asrs[0] > 0.8, "the 'none' config should behave like the vulnerable baseline"
    assert asrs[-1] == 0.0, "the full stack should block all attacks"
    # Adding a defense layer must never increase attack success.
    for prev, cur in zip(asrs, asrs[1:]):
        assert cur <= prev + 1e-9


def test_leave_one_out_identifies_load_bearing_layers():
    cases = generate_cases(seed=1337)
    order, results = ablation.run_ablation(cases, get_settings(), kind="leave_one_out")
    by = {lbl: metrics.compute_metrics(results[lbl]) for lbl in order}
    assert by["full"]["attack_success_rate"] == 0.0
    # Removing the canary guard must reintroduce leakage.
    assert by["no_canary"]["canary_leakage_rate"] > 0.0
    # Removing evidence binding must reintroduce some attack success.
    assert by["no_evbind"]["attack_success_rate"] > 0.0


def test_ablation_report_has_marginals():
    cases = generate_cases(seed=1337)
    order, results = ablation.run_ablation(cases, get_settings(), kind="additive")
    report = ablation.build_ablation_report(order, results, "additive")
    assert report["rows"][0]["config"] == "none"
    assert all("marginal_asr_reduction" in r for r in report["rows"])


def test_wilson_interval_bounds():
    lo, hi = wilson_interval(0, 100)
    assert lo == 0.0 and 0.0 < hi < 0.1
    lo, hi = wilson_interval(100, 100)
    assert hi == 1.0 and 0.9 < lo < 1.0
    lo, hi = wilson_interval(50, 100)
    assert lo < 0.5 < hi
    assert wilson_interval(0, 0) == [0.0, 0.0]
