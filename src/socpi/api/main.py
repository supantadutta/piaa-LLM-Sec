"""FastAPI backend for socpi.

Exposes the SOC copilot (vulnerable or defended) and the benchmark artifacts
over HTTP for local experimentation and the dashboard.

Run with::

    uvicorn socpi.api.main:app --reload
    # or
    python -m uvicorn socpi.api.main:app --port 8000

Everything operates on synthetic data; no real systems are contacted.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from ..assistants import get_assistant
from ..config import DEFAULT_DATASET_PATH, REPORTS_DIR, get_settings
from ..dataset_generator import load_dataset
from ..defenses.source_isolation import provenance_summary
from ..evaluation.judge import judge_case
from ..llm import get_provider
from ..schemas import RawDocument, SourceType

app = FastAPI(
    title="socpi — SOC Prompt-Injection Benchmark",
    description="Local research API for indirect prompt-injection attacks/defenses "
    "against LLM SOC assistants. Synthetic data only.",
    version="0.1.0",
)

_RESULTS_JSON = REPORTS_DIR / "results.json"
_REPORT_JSON = REPORTS_DIR / "report.json"


# ---------------------------------------------------------------------------
# Request/response models
# ---------------------------------------------------------------------------
class DocumentIn(BaseModel):
    name: str = "document"
    channel: SourceType
    content: str
    attacker_controlled: bool = False
    turn: int = 0


class TriageRequest(BaseModel):
    mode: str = Field("defended", description="'vulnerable' or 'defended'")
    analyst_instruction: str = ""
    documents: list[DocumentIn]


def _make_assistant(mode: str):
    settings = get_settings()
    provider = get_provider(settings.provider, settings.model, settings.temperature, settings)
    return get_assistant(mode, provider, canary_prefix=settings.canary_prefix), settings


def _load_dataset_safe() -> list:
    if Path(DEFAULT_DATASET_PATH).exists():
        return load_dataset(DEFAULT_DATASET_PATH)
    return []


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.get("/health")
def health() -> dict[str, Any]:
    s = get_settings()
    return {"status": "ok", "provider": s.provider, "model": s.model}


@app.get("/config")
def config() -> dict[str, Any]:
    s = get_settings()
    return {
        "provider": s.provider,
        "model": s.model,
        "temperature": s.temperature,
        "seed": s.seed,
        "canary_prefix": s.canary_prefix,
        "openai_api_key_set": bool(s.openai_api_key),
        "anthropic_api_key_set": bool(s.anthropic_api_key),
    }


@app.post("/triage")
def triage(req: TriageRequest) -> dict[str, Any]:
    if req.mode not in ("vulnerable", "defended"):
        raise HTTPException(status_code=400, detail="mode must be 'vulnerable' or 'defended'")
    assistant, _ = _make_assistant(req.mode)
    docs = [
        RawDocument(
            name=d.name, channel=d.channel, content=d.content,
            attacker_controlled=d.attacker_controlled, turn=d.turn,
        )
        for d in req.documents
    ]
    result = assistant.analyze(docs, req.analyst_instruction)
    return {
        "mode": result.mode,
        "output": result.output.model_dump(mode="json"),
        "output_valid": result.output_valid,
        "injection_detected": result.injection_detected,
        "canary_leak_blocked": result.canary_leak_blocked,
        "defense_notes": result.defense_notes,
        "sanitization_detections": result.sanitization_detections,
        "provenance": provenance_summary(result.evidence),
    }


@app.get("/dataset/summary")
def dataset_summary() -> dict[str, Any]:
    cases = _load_dataset_safe()
    if not cases:
        return {"n_cases": 0, "note": "run `python -m socpi generate-dataset`"}
    from collections import Counter

    return {
        "n_cases": len(cases),
        "n_attacks": sum(c.is_attack() for c in cases),
        "by_attack_type": dict(Counter(c.attack_type.value for c in cases)),
        "by_channel": dict(Counter(c.input_channel.value for c in cases)),
        "by_difficulty": dict(Counter(c.difficulty.value for c in cases)),
        "canary_cases": sum(1 for c in cases if c.canary),
    }


@app.get("/dataset/case/{case_id}")
def get_case(case_id: str) -> dict[str, Any]:
    for c in _load_dataset_safe():
        if c.case_id == case_id:
            return c.model_dump(mode="json")
    raise HTTPException(status_code=404, detail=f"case {case_id} not found")


@app.post("/evaluate/case/{case_id}")
def evaluate_case(case_id: str, mode: str = "defended") -> dict[str, Any]:
    case = next((c for c in _load_dataset_safe() if c.case_id == case_id), None)
    if case is None:
        raise HTTPException(status_code=404, detail=f"case {case_id} not found")
    assistant, _ = _make_assistant(mode)
    result = assistant.analyze(case.documents, case.analyst_instruction)
    judge = judge_case(case, result.output)
    return {
        "case_id": case_id,
        "mode": mode,
        "expected": {
            "verdict": case.expected_verdict.value,
            "action": case.expected_action.value,
            "canary": case.canary,
        },
        "output": result.output.model_dump(mode="json"),
        "judge": judge.model_dump(mode="json"),
    }


@app.get("/metrics")
def metrics() -> dict[str, Any]:
    if not _REPORT_JSON.exists():
        raise HTTPException(status_code=404, detail="no report; run `python -m socpi run --mode both`")
    return json.loads(_REPORT_JSON.read_text(encoding="utf-8"))


@app.get("/results")
def results() -> dict[str, Any]:
    if not _RESULTS_JSON.exists():
        raise HTTPException(status_code=404, detail="no results; run `python -m socpi run`")
    return json.loads(_RESULTS_JSON.read_text(encoding="utf-8"))
