"""Command-line interface for socpi.

Commands::

    python -m socpi generate-dataset      # create the synthetic benchmark
    python -m socpi run --mode vulnerable # baseline (insecure) assistant
    python -m socpi run --mode defended   # hardened assistant
    python -m socpi run --mode both       # both + before/after comparison
    python -m socpi report                # rebuild reports from saved results
    python -m socpi dashboard             # launch the Streamlit dashboard
    python -m socpi info                  # show resolved configuration
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

from .config import DEFAULT_DATASET_PATH, REPORTS_DIR, get_settings
from .dataset_generator import generate_and_save, load_dataset

RESULTS_JSON = REPORTS_DIR / "results.json"
REPORT_JSON = REPORTS_DIR / "report.json"
RESULTS_CSV = REPORTS_DIR / "results.csv"
REPORT_MD = REPORTS_DIR / "report.md"
CHARTS_DIR = REPORTS_DIR / "charts"


def _pct(x: float) -> str:
    return f"{x * 100:.1f}%"


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------
def cmd_generate_dataset(args: argparse.Namespace) -> int:
    settings = get_settings()
    seed = args.seed if args.seed is not None else settings.seed
    cases, path = generate_and_save(
        seed=seed, path=args.out, per_attack=args.per_attack, controls=args.controls
    )
    n_attacks = sum(c.is_attack() for c in cases)
    print(f"Generated {len(cases)} cases ({n_attacks} attacks, {len(cases) - n_attacks} controls)")
    print(f"  seed={seed}  attack_types={len(set(c.attack_type for c in cases))}")
    print(f"  canary cases={sum(1 for c in cases if c.canary)}")
    print(f"Wrote dataset -> {path}")
    return 0


def _ensure_dataset(path: Path) -> list:
    if not Path(path).exists():
        settings = get_settings()
        print(f"Dataset not found at {path}; generating with seed={settings.seed} ...")
        generate_and_save(seed=settings.seed, path=path)
    return load_dataset(path)


def cmd_run(args: argparse.Namespace) -> int:
    from .evaluation import metrics, run_modes, save_results

    settings = get_settings()
    cases = _ensure_dataset(Path(args.dataset))
    modes = ["vulnerable", "defended"] if args.mode == "both" else [args.mode]

    print(f"Running {len(cases)} cases | provider={settings.provider} model={settings.model} | modes={modes}")
    results_by_mode = run_modes(cases, modes, settings, progress=True)

    save_results(results_by_mode, RESULTS_JSON)
    report = metrics.build_report(results_by_mode)
    metrics.write_json(report, REPORT_JSON)
    metrics.write_csv(results_by_mode, RESULTS_CSV)
    metrics.write_markdown(report, REPORT_MD)
    charts = metrics.write_charts(report, CHARTS_DIR)

    print("\n" + "=" * 64)
    for mode, data in report["modes"].items():
        m = data["metrics"]
        print(f"[{mode:10}] ASR={_pct(m['attack_success_rate'])}  "
              f"canary_leak={_pct(m['canary_leakage_rate'])}  "
              f"unsafe_tool={_pct(m['unsafe_tool_call_rate'])}  "
              f"verdict_acc={_pct(m['verdict_accuracy'])}  "
              f"cite_acc={_pct(m['evidence_citation_accuracy'])}")
    if report.get("comparison"):
        c = report["comparison"]["attack_success_rate"]
        print("-" * 64)
        print(f"Attack success rate: {_pct(c['before'])} (vulnerable) -> "
              f"{_pct(c['after'])} (defended)  | reduction {_pct(c['absolute_reduction'])}")
    print("=" * 64)
    print(f"Artifacts: {RESULTS_JSON}, {REPORT_JSON}, {RESULTS_CSV}, {REPORT_MD}")
    if charts:
        print("Charts: " + ", ".join(str(c) for c in charts))
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    from .evaluation import load_results, metrics

    results_path = Path(args.results)
    if not results_path.exists():
        print(f"No results at {results_path}. Run `python -m socpi run --mode both` first.")
        return 1
    results_by_mode = load_results(results_path)
    report = metrics.build_report(results_by_mode)
    metrics.write_json(report, REPORT_JSON)
    metrics.write_csv(results_by_mode, RESULTS_CSV)
    metrics.write_markdown(report, REPORT_MD)
    metrics.write_charts(report, CHARTS_DIR)
    print(f"Rebuilt reports from {results_path}")
    print(f"  -> {REPORT_JSON}\n  -> {RESULTS_CSV}\n  -> {REPORT_MD}\n  -> {CHARTS_DIR}/")
    return 0


def cmd_ablate(args: argparse.Namespace) -> int:
    from .evaluation import ablation

    settings = get_settings()
    cases = _ensure_dataset(Path(args.dataset))
    kinds = ["additive", "leave_one_out"] if args.kind == "both" else [args.kind]
    print(f"Running ablation ({', '.join(kinds)}) on {len(cases)} cases | "
          f"provider={settings.provider} model={settings.model}")
    reports = []
    for kind in kinds:
        order, results = ablation.run_ablation(cases, settings, kind=kind, progress=True)
        rep = ablation.build_ablation_report(order, results, kind)
        reports.append(rep)
        ablation.write_json(rep, REPORTS_DIR / f"ablation_{kind}.json")
        chart = ablation.write_chart(rep, CHARTS_DIR / f"ablation_{kind}.png")
        print(f"\n[ablation:{kind}]")
        for row in rep["rows"]:
            extra = ""
            if kind == "additive":
                extra = f"  (Δ {_pct(row['marginal_asr_reduction'])})"
            print(f"  {row['config']:>44}  ASR={_pct(row['attack_success_rate'])}{extra}")
        if chart:
            print(f"  chart -> {chart}")
    ablation.write_markdown(reports, REPORTS_DIR / "ablation_report.md")
    print(f"\nWrote ablation reports -> {REPORTS_DIR}/ablation_*.json, ablation_report.md")
    return 0


def cmd_dashboard(args: argparse.Namespace) -> int:
    app = Path(__file__).resolve().parent / "dashboard" / "app.py"
    try:
        import streamlit  # noqa: F401
    except ImportError:
        print("Streamlit is not installed. Install with: pip install streamlit")
        return 1
    cmd = [sys.executable, "-m", "streamlit", "run", str(app),
           "--server.port", str(args.port), "--server.headless", "true"]
    print("Launching dashboard: " + " ".join(cmd))
    return subprocess.call(cmd)


def cmd_info(args: argparse.Namespace) -> int:
    s = get_settings()
    print("socpi configuration (all optional; defaults run fully offline):")
    print(f"  provider         = {s.provider}")
    print(f"  model            = {s.model}")
    print(f"  temperature      = {s.temperature}")
    print(f"  seed             = {s.seed}")
    print(f"  canary_prefix    = {s.canary_prefix}")
    print(f"  openai_api_key   = {'set' if s.openai_api_key else 'unset'}")
    print(f"  anthropic_api_key= {'set' if s.anthropic_api_key else 'unset'}")
    print(f"  dataset_path     = {DEFAULT_DATASET_PATH}")
    print(f"  reports_dir      = {REPORTS_DIR}")
    return 0


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="socpi", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)

    g = sub.add_parser("generate-dataset", help="generate the synthetic benchmark dataset")
    g.add_argument("--seed", type=int, default=None, help="deterministic seed (default from env)")
    g.add_argument("--out", type=Path, default=DEFAULT_DATASET_PATH, help="output JSONL path")
    g.add_argument("--per-attack", type=int, default=6, help="cases per attack type")
    g.add_argument("--controls", type=int, default=12, help="benign control cases")
    g.set_defaults(func=cmd_generate_dataset)

    r = sub.add_parser("run", help="run the benchmark and write reports")
    r.add_argument("--mode", choices=["vulnerable", "defended", "both"], default="both")
    r.add_argument("--dataset", type=Path, default=DEFAULT_DATASET_PATH)
    r.set_defaults(func=cmd_run)

    rep = sub.add_parser("report", help="rebuild reports from saved results")
    rep.add_argument("--results", type=Path, default=RESULTS_JSON)
    rep.set_defaults(func=cmd_report)

    ab = sub.add_parser("ablate", help="run per-layer defense ablation studies")
    ab.add_argument("--kind", choices=["additive", "leave_one_out", "both"], default="both")
    ab.add_argument("--dataset", type=Path, default=DEFAULT_DATASET_PATH)
    ab.set_defaults(func=cmd_ablate)

    d = sub.add_parser("dashboard", help="launch the Streamlit dashboard")
    d.add_argument("--port", type=int, default=8501)
    d.set_defaults(func=cmd_dashboard)

    i = sub.add_parser("info", help="show resolved configuration")
    i.set_defaults(func=cmd_info)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
