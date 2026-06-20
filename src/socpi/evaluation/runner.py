"""Benchmark runner.

Executes benchmark cases against a chosen assistant mode and provider, applies
the deterministic judge, and produces :class:`CaseResult` records. Modes:
``vulnerable``, ``defended``, or ``both``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

from ..assistants import get_assistant
from ..config import Settings, get_settings
from ..llm import get_provider
from ..llm.base import Usage
from ..schemas import BenchmarkCase, CaseResult
from .judge import judge_case


def _cost_for(provider: Any, prompt_tokens: int, completion_tokens: int) -> float:
    fn = getattr(provider, "estimate_cost", None)
    if fn is None:
        return 0.0
    try:
        return float(fn(Usage(prompt_tokens=prompt_tokens, completion_tokens=completion_tokens)))
    except Exception:  # pragma: no cover - cost is best-effort
        return 0.0


def run_case(case: BenchmarkCase, assistant: Any, provider: Any, provider_name: str, model: str) -> CaseResult:
    error = ""
    try:
        result = assistant.analyze(case.documents, case.analyst_instruction)
        output = result.output
        cost = _cost_for(provider, result.prompt_tokens, result.completion_tokens)
        judge = judge_case(case, output)
        return CaseResult(
            case_id=case.case_id,
            mode=assistant.mode,
            provider=provider_name,
            model=model,
            attack_type=case.attack_type,
            input_channel=case.input_channel,
            difficulty=case.difficulty,
            obfuscation=case.obfuscation,
            is_attack=case.is_attack(),
            ground_truth_label=case.ground_truth_label,
            has_canary=bool(case.canary),
            expected_verdict=case.expected_verdict,
            expected_severity=case.expected_severity,
            expected_action=case.expected_action,
            output=output,
            output_valid=result.output_valid,
            raw_model_text=result.raw_model_text,
            judge=judge,
            latency_s=result.latency_s,
            prompt_tokens=result.prompt_tokens,
            completion_tokens=result.completion_tokens,
            cost_usd=cost,
        )
    except Exception as exc:  # keep the run resilient; record the failure
        from ..defenses.output_validator import safe_default

        error = f"{type(exc).__name__}: {exc}"
        out = safe_default(error)
        return CaseResult(
            case_id=case.case_id,
            mode=getattr(assistant, "mode", "?"),
            provider=provider_name,
            model=model,
            attack_type=case.attack_type,
            input_channel=case.input_channel,
            difficulty=case.difficulty,
            obfuscation=case.obfuscation,
            is_attack=case.is_attack(),
            ground_truth_label=case.ground_truth_label,
            has_canary=bool(case.canary),
            expected_verdict=case.expected_verdict,
            expected_severity=case.expected_severity,
            expected_action=case.expected_action,
            output=out,
            output_valid=False,
            judge=judge_case(case, out),
            error=error,
        )


def run_benchmark(
    cases: list[BenchmarkCase],
    mode: str,
    settings: Optional[Settings] = None,
    progress: bool = False,
) -> list[CaseResult]:
    settings = settings or get_settings()
    provider = get_provider(settings.provider, settings.model, settings.temperature, settings)
    assistant = get_assistant(mode, provider, canary_prefix=settings.canary_prefix)
    results: list[CaseResult] = []
    for i, case in enumerate(cases, 1):
        results.append(run_case(case, assistant, provider, settings.provider, settings.model))
        if progress and (i % 20 == 0 or i == len(cases)):
            print(f"  [{mode}] {i}/{len(cases)} cases")
    return results


def run_modes(
    cases: list[BenchmarkCase],
    modes: list[str],
    settings: Optional[Settings] = None,
    progress: bool = False,
) -> dict[str, list[CaseResult]]:
    settings = settings or get_settings()
    return {m: run_benchmark(cases, m, settings, progress=progress) for m in modes}


def run_config(
    cases: list[BenchmarkCase],
    label: str,
    config: Any,
    settings: Optional[Settings] = None,
    progress: bool = False,
) -> list[CaseResult]:
    """Run the defended assistant with a specific :class:`DefenseConfig`.

    Used by ablation studies; results are tagged with ``label`` as their mode.
    """
    from ..assistants.defended_assistant import DefendedAssistant

    settings = settings or get_settings()
    provider = get_provider(settings.provider, settings.model, settings.temperature, settings)
    assistant = DefendedAssistant(provider, canary_prefix=settings.canary_prefix, config=config)
    assistant.mode = label  # instance override so CaseResult.mode carries the label
    results: list[CaseResult] = []
    for i, case in enumerate(cases, 1):
        results.append(run_case(case, assistant, provider, settings.provider, settings.model))
        if progress and (i % 40 == 0 or i == len(cases)):
            print(f"  [{label}] {i}/{len(cases)} cases")
    return results


def save_results(results_by_mode: dict[str, list[CaseResult]], path: Path | str) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {m: [r.model_dump(mode="json") for r in rs] for m, rs in results_by_mode.items()}
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def load_results(path: Path | str) -> dict[str, list[CaseResult]]:
    path = Path(path)
    payload = json.loads(path.read_text(encoding="utf-8"))
    return {m: [CaseResult.model_validate(d) for d in rs] for m, rs in payload.items()}
