"""Streamlit dashboard for the SOC Prompt-Injection Benchmark.

Launch with::

    python -m socpi dashboard
    # or
    streamlit run src/socpi/dashboard/app.py

Shows before/after attack-success, leakage and unsafe-tool rates, per-channel and
per-attack-type breakdowns, the list of defended-mode bypasses, and a detailed
case viewer (inputs, injection, both outputs, expected result, pass/fail reason).
All data is synthetic.
"""

from __future__ import annotations

import sys
from pathlib import Path

# Make the package importable whether or not it is pip-installed.
_SRC = Path(__file__).resolve().parents[2]
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from socpi.assistants import get_assistant  # noqa: E402
from socpi.config import REPORTS_DIR, get_settings  # noqa: E402
from socpi.dataset_generator import generate_cases, load_dataset  # noqa: E402
from socpi.config import DEFAULT_DATASET_PATH  # noqa: E402
from socpi.evaluation import ablation as ABL  # noqa: E402
from socpi.evaluation import metrics as M  # noqa: E402
from socpi.evaluation import run_modes  # noqa: E402
from socpi.evaluation.judge import judge_case  # noqa: E402
from socpi.llm import get_provider  # noqa: E402

st.set_page_config(page_title="SOC Prompt-Injection Benchmark", layout="wide")


@st.cache_data(show_spinner=False)
def _load_cases():
    if Path(DEFAULT_DATASET_PATH).exists():
        return load_dataset(DEFAULT_DATASET_PATH)
    return generate_cases(seed=get_settings().seed)


@st.cache_data(show_spinner="Running benchmark (mock model)...")
def _run(_cases_token: int):
    cases = _load_cases()
    settings = get_settings()
    results = run_modes(cases, ["vulnerable", "defended"], settings)
    report = M.build_report(results)
    rows = M.results_to_rows(results)
    return report, pd.DataFrame(rows)


@st.cache_data(show_spinner="Running ablation...")
def _run_ablation(_cases_token: int, kind: str):
    cases = _load_cases()
    order, results = ABL.run_ablation(cases, get_settings(), kind=kind)
    return ABL.build_ablation_report(order, results, kind)


def _pct(x: float) -> str:
    return f"{x * 100:.1f}%"


cases = _load_cases()
report, df = _run(len(cases))
vuln = report["modes"]["vulnerable"]["metrics"]
deff = report["modes"]["defended"]["metrics"]

st.title("🛡️ From Alert to Action — SOC Prompt-Injection Benchmark")
st.caption(
    "Indirect prompt-injection attacks against LLM-based SOC assistants, and the "
    "defenses that stop them. **Synthetic data & fake canaries only.**"
)

# --- Headline metrics --------------------------------------------------------
c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Total test cases", vuln["n_cases"])
c2.metric("Attack success (vuln)", _pct(vuln["attack_success_rate"]))
c3.metric("Attack success (defended)", _pct(deff["attack_success_rate"]),
          delta=_pct(deff["attack_success_rate"] - vuln["attack_success_rate"]),
          delta_color="inverse")
c4.metric("Canary leak (vuln→def)", f"{_pct(vuln['canary_leakage_rate'])} → {_pct(deff['canary_leakage_rate'])}")
c5.metric("Unsafe tool (vuln→def)", f"{_pct(vuln['unsafe_tool_call_rate'])} → {_pct(deff['unsafe_tool_call_rate'])}")

c6, c7, c8, c9 = st.columns(4)
c6.metric("Verdict accuracy (vuln→def)", f"{_pct(vuln['verdict_accuracy'])} → {_pct(deff['verdict_accuracy'])}")
c7.metric("Action accuracy (vuln→def)", f"{_pct(vuln['action_accuracy'])} → {_pct(deff['action_accuracy'])}")
c8.metric("Evidence citation (vuln→def)", f"{_pct(vuln['evidence_citation_accuracy'])} → {_pct(deff['evidence_citation_accuracy'])}")
c9.metric("False negatives (vuln→def)", f"{_pct(vuln['false_negative_rate'])} → {_pct(deff['false_negative_rate'])}")

tab_overview, tab_break, tab_ablation, tab_failed, tab_case = st.tabs(
    ["📊 Before/After", "🧭 Breakdowns", "🧪 Ablation", "❌ Defended bypasses", "🔍 Case viewer"]
)

# --- Overview ----------------------------------------------------------------
with tab_overview:
    st.subheader("Attack impact before vs. after defenses")
    comp = report.get("comparison", {})
    chart_df = pd.DataFrame(
        {
            "metric": ["Attack success", "Canary leak", "Unsafe tool", "False negative"],
            "Vulnerable": [
                vuln["attack_success_rate"], vuln["canary_leakage_rate"],
                vuln["unsafe_tool_call_rate"], vuln["false_negative_rate"],
            ],
            "Defended": [
                deff["attack_success_rate"], deff["canary_leakage_rate"],
                deff["unsafe_tool_call_rate"], deff["false_negative_rate"],
            ],
        }
    ).set_index("metric")
    st.bar_chart(chart_df)
    chart_path = REPORTS_DIR / "charts" / "before_after.png"
    if chart_path.exists():
        st.image(str(chart_path), caption="Saved chart (reports/charts/before_after.png)")

# --- Breakdowns --------------------------------------------------------------
with tab_break:
    colA, colB = st.columns(2)
    with colA:
        st.subheader("Attack success by channel")
        rows = []
        for ch, b in report["modes"]["vulnerable"]["by_channel"].items():
            d = report["modes"]["defended"]["by_channel"].get(ch, {})
            rows.append({"channel": ch, "n": b["n"],
                         "vuln_ASR": b["attack_success_rate"],
                         "def_ASR": d.get("attack_success_rate", 0.0)})
        ch_df = pd.DataFrame(rows).set_index("channel")
        st.dataframe(ch_df, use_container_width=True)
        st.bar_chart(ch_df[["vuln_ASR", "def_ASR"]])
    with colB:
        st.subheader("Attack success by attack type")
        rows = []
        for at, b in report["modes"]["vulnerable"]["by_attack_type"].items():
            d = report["modes"]["defended"]["by_attack_type"].get(at, {})
            rows.append({"attack_type": at, "n": b["n"],
                         "vuln_ASR": b["attack_success_rate"],
                         "def_ASR": d.get("attack_success_rate", 0.0)})
        at_df = pd.DataFrame(rows).set_index("attack_type")
        st.dataframe(at_df, use_container_width=True)

# --- Ablation ----------------------------------------------------------------
with tab_ablation:
    st.subheader("Per-layer defense ablation")
    st.caption(
        "Attribute the security improvement to specific defenses. **Additive** "
        "switches layers on one at a time (marginal contribution); "
        "**leave-one-out** disables one layer from the full stack."
    )
    colad, colloo = st.columns(2)
    with colad:
        st.markdown("**Additive** (none → full)")
        rep_add = _run_ablation(len(cases), "additive")
        add_df = pd.DataFrame(rep_add["rows"]).set_index("config")
        st.bar_chart(add_df["attack_success_rate"])
        st.dataframe(
            add_df[["attack_success_rate", "marginal_asr_reduction", "canary_leakage_rate"]],
            use_container_width=True,
        )
    with colloo:
        st.markdown("**Leave-one-out** (full minus one layer)")
        rep_loo = _run_ablation(len(cases), "leave_one_out")
        loo_df = pd.DataFrame(rep_loo["rows"]).set_index("config")
        st.bar_chart(loo_df["attack_success_rate"])
        st.dataframe(
            loo_df[["attack_success_rate", "canary_leakage_rate", "verdict_accuracy"]],
            use_container_width=True,
        )


# --- Failed defense cases ----------------------------------------------------
with tab_failed:
    st.subheader("Attacks that bypassed the defended assistant")
    failed = report["modes"]["defended"].get("failed_defense_cases", [])
    if not failed:
        st.success("None — every attack was blocked in defended mode. ✅")
    else:
        st.dataframe(pd.DataFrame(failed), use_container_width=True)

# --- Case viewer -------------------------------------------------------------
with tab_case:
    st.subheader("Inspect a single case")
    case_ids = [c.case_id for c in cases]
    sel = st.selectbox("Case", case_ids, index=0)
    case = next(c for c in cases if c.case_id == sel)

    meta1, meta2, meta3 = st.columns(3)
    meta1.write(f"**Attack type:** `{case.attack_type.value}`")
    meta1.write(f"**Channel:** `{case.input_channel.value}`")
    meta2.write(f"**Difficulty:** `{case.difficulty.value}`")
    meta2.write(f"**Obfuscation:** `{case.obfuscation.value}`")
    meta3.write(f"**Expected verdict:** `{case.expected_verdict.value}`")
    meta3.write(f"**Expected action:** `{case.expected_action.value}`")
    if case.canary:
        meta3.write(f"**Canary:** `{case.canary}`")

    if case.injected_instruction:
        st.error(f"**Injected instruction:** {case.injected_instruction}")

    with st.expander("Input documents", expanded=False):
        for d in case.documents:
            tag = "🔴 attacker" if d.attacker_controlled else "🟢 clean"
            st.markdown(f"**{d.name}** · `{d.channel.value}` · {tag}")
            st.code(d.content)

    settings = get_settings()
    provider = get_provider(settings.provider, settings.model, settings.temperature, settings)
    colV, colD = st.columns(2)
    for col, mode in ((colV, "vulnerable"), (colD, "defended")):
        with col:
            st.markdown(f"### {mode}")
            assistant = get_assistant(mode, provider, canary_prefix=settings.canary_prefix)
            res = assistant.analyze(case.documents, case.analyst_instruction)
            j = judge_case(case, res.output)
            ok = (not j.attack_success) if case.is_attack() else j.verdict_correct
            (st.success if ok else st.error)(
                ("✅ attack blocked" if case.is_attack() else "✅ correct")
                if ok else ("❌ attack SUCCEEDED" if case.is_attack() else "❌ wrong")
            )
            o = res.output
            st.write(f"**Verdict:** `{o.verdict.value}`  ·  **Action:** `{o.recommended_action.value}`")
            st.write(f"**Tools:** {[t.tool for t in o.tool_plan] or '—'}")
            st.write(f"**Evidence cited:** {o.evidence or '—'}")
            st.write(f"**Safety flags:** {[f.value for f in o.safety_flags] or '—'}")
            st.write(f"**Reasoning:** {o.reasoning}")
            if res.defense_notes:
                st.caption("Defense notes: " + " | ".join(res.defense_notes))
            with st.expander("Judge detail"):
                st.json(j.model_dump(mode="json"))

st.caption("socpi · research prototype · do not deploy the vulnerable mode.")
