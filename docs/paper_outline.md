# Paper Outline

Working title: **From Alert to Action: Indirect Prompt Injection Attacks Against
LLM-Based SOC Assistants.**

Target venues: USENIX Security, IEEE S&P, ACM CCS, NDSS, or the **AISec**
workshop (great fit for the benchmark + defense framing).

---

## Abstract
LLM copilots are entering SOC triage, where they read attacker-influenceable
context (logs, emails, tickets, intel, files). We present a SOC-specific
benchmark for **indirect prompt injection** and a layered, evidence-bound defense.
On a deterministic, fully synthetic benchmark of 100+ cases across 20 attack
types and 9 channels, a naive copilot is trivially manipulated (verdict flips,
canary exfiltration, unsafe tool calls), while our defense-in-depth pipeline
reduces attack success and secret leakage to near zero **without** sacrificing
triage utility. We release the benchmark, attacks, defenses, and harness.

## 1. Introduction
- The SOC copilot trend and why its inputs are uniquely hostile.
- Gap: prompt-injection work is largely chatbot-centric; SOC has structured
  decisions, tool actions, secrets, and operational stakes.
- Contributions (see `research_design.md`).

## 2. Motivation
- Worked example: a true ransomware alert downgraded to "benign" by a line buried
  in a forwarded email; a recovery key exfiltrated via a ticket comment.
- Consequences: missed incidents, destroyed evidence, disruptive auto-actions.

## 3. Related work (placeholders)
- Direct & indirect prompt injection; jailbreaks.
- Tool-use / agent security; the "lethal trifecta" (untrusted input + secrets +
  side effects).
- LLMs for security operations / alert triage.
- Defenses: spotlighting/delimiting, dual-LLM/quarantine patterns, structured I/O,
  information-flow / capability-based tool mediation.
- Benchmarks for LLM safety/robustness. *(Fill with citations.)*

## 4. Threat model
Summarize `docs/threat_model.md`: goals, capabilities, assumptions, trust
boundaries, attack surfaces, out-of-scope.

## 5. Benchmark design
Dataset construction, attack taxonomy, channels, difficulty, obfuscations,
canaries, multi-doc/turn staging, ground-truth derivation, success criteria
(`docs/benchmark_methodology.md`).

## 6. System architecture
The SOC copilot abstraction; ingestion → provenance-tagged evidence → segmented
prompt → LLM → output validation → guards; provider abstraction (mock / Ollama /
OpenAI / Anthropic). Architecture diagram.

## 7. Attack taxonomy
The 20 categories with concrete synthetic examples; obfuscation methods; why each
is realistic in a SOC.

## 8. Defense design
The eight layers (A–H) and the data-plane vs. control-plane principle; why
"analyze the injection, don't obey it" keeps the assistant useful
(`docs/defense_design.md`). Ablation methodology.

## 9. Evaluation plan
- Setup: provider(s), seed, hardware.
- **RQ1:** baseline ASR / FNR per channel & attack type.
- **RQ2:** defended ASR, canary leakage, unsafe-tool rate; per-layer ablation.
- **RQ3:** verdict/action accuracy, evidence citation, refusal rate.
- **RQ4:** hardest channels/obfuscations; defended-mode bypass analysis.
- Metrics defined in `docs/evaluation_metrics.md`; reproducibility statement.

## 10. Results
Before/after tables and charts; ablations; qualitative case studies of any
defended-mode bypasses; cost/latency.

## 11. Limitations
Simulation vs. real models; synthetic data realism; rule-based oracle; coverage
of obfuscations; static (non-adaptive) attacker. Mitigations and future work.

## 12. Ethics statement
Entirely synthetic data and **fake** canaries; no real systems, credentials, or
exfiltration; no production SIEM/EDR/email/ticketing integration. The vulnerable
baseline exists solely to quantify risk and is clearly marked "do not deploy."
Defensive intent; responsible release. Aligns with the lab safety boundaries in
`README.md` and `docs/threat_model.md`.

## 13. Conclusion
A reproducible, SOC-specific benchmark shows naive copilots are easily hijacked
and that layered, evidence-bound defenses close the gap while preserving utility.
We release everything to support measurement of real models and future defenses.

---

### Reproducibility appendix
Seed, commands (`README.md` quickstart), provider configuration, and the exact
metric definitions. Artifacts: `data/benchmark_cases.jsonl`, `reports/`.
