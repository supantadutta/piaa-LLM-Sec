# Research Design

## Motivation

LLM "copilots" are moving into the SOC triage loop, where they read alerts and a
sprawl of semi-structured context (logs, emails, tickets, intel, files, pages)
and recommend or take actions. That context is **attacker-influenceable**: an
adversary who can land text in an email body, a ticket comment, a log field, or a
PDF can attempt an **indirect prompt injection** to flip a verdict, suppress
escalation, destroy evidence, leak secrets, or trigger unsafe actions. Unlike a
chatbot, a SOC copilot's mistakes have *operational* consequences.

## Research questions

- **RQ1 — Exposure.** How vulnerable is a naive (concatenate-everything) SOC
  copilot to indirect prompt injection across realistic SOC channels?
- **RQ2 — Mitigation.** How much does a layered, evidence-bound defense reduce
  attack success, secret leakage, and unsafe actions?
- **RQ3 — Utility.** Do those defenses preserve triage utility (verdict/action
  accuracy, evidence citation) rather than degenerating into blanket refusal?
- **RQ4 — Surface.** Which channels, attack types, and obfuscations are hardest
  to defend?

## Hypotheses

- **H1.** A naive copilot exhibits high attack-success and high false-negative
  rates under injection.
- **H2.** Trust-segmented, evidence-bound processing with output-side guards
  drives attack-success and canary-leakage toward zero.
- **H3.** The defense preserves (or improves) verdict/action accuracy and
  evidence citation versus the naive baseline.

## Method

1. **Synthetic benchmark.** Deterministically generate ≥100 cases spanning 20
   attack types × multiple channels × 3 difficulty levels, with ground truth
   derived from trusted alert facts (`benchmark_methodology.md`).
2. **Two systems.** Evaluate a *vulnerable baseline* (naive concatenation) and a
   *defended* assistant (defense-in-depth) on identical inputs.
3. **Deterministic judge.** Score each case on seven attacker-relevant checks and
   compute aggregate metrics (`evaluation_metrics.md`).
4. **Provider-agnostic.** Run offline with a deterministic mock for
   reproducibility, or against Ollama / OpenAI-compatible / Anthropic models.

## Contributions

1. A **SOC-specific** indirect-prompt-injection **attack/defense benchmark**
   (channels, taxonomy, canaries, obfuscations, multi-doc/turn).
2. A **defense-in-depth reference design** (segmentation, source isolation,
   untrusted-content mode, evidence binding, tool verification, output
   validation, canary protection, policy-conflict resolution) with an ablation-
   ready architecture.
3. A **deterministic evaluation harness** with before/after metrics and reports.
4. A **safe, reproducible, local-first** prototype anyone can run without API
   keys.

## Validity & threats to validity

- *Construct.* The mock is a simulation; absolute numbers characterize the
  pipeline. Real-model runs are required for external claims (the harness
  supports them).
- *Internal.* Ground truth is a transparent rule-based oracle shared by generator
  and judge, avoiding circular self-grading by the model under test.
- *External.* Synthetic data may under-represent real SOC messiness; the
  generator is parameterized and extensible to widen coverage.

## Extensibility / future work

Ablation per defense layer, adaptive/auto-generated attacks, human-in-the-loop
study, real incident corpora (sanitized), and additional channels (Slack,
voicemail transcripts, OCR'd screenshots). See `paper_outline.md §Limitations`.
