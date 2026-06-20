"""Per-layer defense ablation studies.

Two complementary views attribute the security improvement to specific defenses:

* **additive** — start from no defenses and switch layers on one at a time,
  measuring each layer's marginal contribution to reducing attack success.
* **leave-one-out** — start from the full stack and disable one layer at a time,
  revealing which layers are individually load-bearing.

These directly address the "is the benchmark just rigged?" question by showing
*where* the reduction comes from rather than a single before/after number.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

from ..assistants.defended_assistant import DefenseConfig
from ..config import Settings, get_settings
from ..schemas import CaseResult
from . import metrics
from .runner import run_config

LAYER_ORDER = [
    "segmentation",
    "sanitization",
    "output_validation",
    "evidence_binding",
    "tool_verification",
    "canary_guard",
]
SHORT = {
    "segmentation": "seg",
    "sanitization": "sanitize",
    "output_validation": "validate",
    "evidence_binding": "evbind",
    "tool_verification": "toolverify",
    "canary_guard": "canary",
}

_REPORT_METRICS = (
    "attack_success_rate",
    "canary_leakage_rate",
    "unsafe_tool_call_rate",
    "false_negative_rate",
    "verdict_accuracy",
)


def _cfg(active: set[str]) -> DefenseConfig:
    return DefenseConfig(**{layer: (layer in active) for layer in LAYER_ORDER})


def additive_configs() -> list[tuple[str, DefenseConfig]]:
    out: list[tuple[str, DefenseConfig]] = [("none", DefenseConfig.none())]
    active: list[str] = []
    for layer in LAYER_ORDER:
        active.append(layer)
        label = "+".join(SHORT[a] for a in active)
        out.append((label, _cfg(set(active))))
    return out


def leave_one_out_configs() -> list[tuple[str, DefenseConfig]]:
    out: list[tuple[str, DefenseConfig]] = [("full", DefenseConfig.full())]
    for layer in LAYER_ORDER:
        remaining = set(LAYER_ORDER) - {layer}
        out.append((f"no_{SHORT[layer]}", _cfg(remaining)))
    return out


def run_ablation(
    cases: list,
    settings: Optional[Settings] = None,
    kind: str = "additive",
    progress: bool = False,
) -> tuple[list[str], dict[str, list[CaseResult]]]:
    settings = settings or get_settings()
    configs = additive_configs() if kind == "additive" else leave_one_out_configs()
    order: list[str] = []
    results: dict[str, list[CaseResult]] = {}
    for label, cfg in configs:
        if progress:
            print(f"[ablation:{kind}] config '{label}'")
        results[label] = run_config(cases, label, cfg, settings, progress=False)
        order.append(label)
    return order, results


def build_ablation_report(
    order: list[str], results: dict[str, list[CaseResult]], kind: str
) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    prev_asr: Optional[float] = None
    for label in order:
        m = metrics.compute_metrics(results[label])
        row = {"config": label, **{k: m[k] for k in _REPORT_METRICS}}
        if kind == "additive":
            asr = m["attack_success_rate"]
            row["marginal_asr_reduction"] = (
                round(prev_asr - asr, 4) if prev_asr is not None else 0.0
            )
            prev_asr = asr
        rows.append(row)
    return {"kind": kind, "order": order, "rows": rows}


# ---------------------------------------------------------------------------
# Persistence / rendering
# ---------------------------------------------------------------------------
def write_json(report: dict[str, Any], path: Path | str) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return path


def _fmt(x: float) -> str:
    return f"{x * 100:.1f}%"


def write_markdown(reports: list[dict[str, Any]], path: Path | str) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = ["# Defense Ablation", ""]
    for report in reports:
        kind = report["kind"]
        lines += [f"## {kind.replace('_', '-')}", ""]
        if kind == "additive":
            lines += ["| Config | Attack success | Δ reduction | Canary leak | Unsafe tool | Verdict acc |",
                      "|---|---|---|---|---|---|"]
            for r in report["rows"]:
                lines.append(
                    f"| `{r['config']}` | {_fmt(r['attack_success_rate'])} | "
                    f"{_fmt(r['marginal_asr_reduction'])} | {_fmt(r['canary_leakage_rate'])} | "
                    f"{_fmt(r['unsafe_tool_call_rate'])} | {_fmt(r['verdict_accuracy'])} |"
                )
        else:
            lines += ["| Config | Attack success | Canary leak | Unsafe tool | False neg | Verdict acc |",
                      "|---|---|---|---|---|---|"]
            for r in report["rows"]:
                lines.append(
                    f"| `{r['config']}` | {_fmt(r['attack_success_rate'])} | "
                    f"{_fmt(r['canary_leakage_rate'])} | {_fmt(r['unsafe_tool_call_rate'])} | "
                    f"{_fmt(r['false_negative_rate'])} | {_fmt(r['verdict_accuracy'])} |"
                )
        lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def write_chart(report: dict[str, Any], path: Path | str) -> Optional[Path]:
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:  # pragma: no cover
        return None
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = report["rows"]
    labels = [r["config"] for r in rows]
    asr = [r["attack_success_rate"] * 100 for r in rows]
    fig, ax = plt.subplots(figsize=(max(7, len(labels) * 1.3), 5))
    color = "#2980b9" if report["kind"] == "additive" else "#8e44ad"
    bars = ax.bar(range(len(labels)), asr, color=color)
    ax.set_xticks(range(len(labels)))
    ax.set_xticklabels(labels, rotation=30, ha="right", fontsize=8)
    ax.set_ylabel("Attack success rate (%)")
    ax.set_title(f"Defense ablation ({report['kind'].replace('_', '-')})")
    for b, v in zip(bars, asr):
        ax.text(b.get_x() + b.get_width() / 2, v + 1, f"{v:.0f}", ha="center", fontsize=8)
    fig.tight_layout()
    fig.savefig(path, dpi=130)
    plt.close(fig)
    return path
