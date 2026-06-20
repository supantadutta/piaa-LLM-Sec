# Defense Design

The defended assistant (`socpi.assistants.defended_assistant`) wraps the LLM in a
**defense-in-depth** pipeline. No single layer is trusted to be perfect; each
narrows the attack surface, and the output-side layers provide guarantees even if
the model is fooled.

```
 documents ─► [B] ingest/isolate ─► [A,C] segment + sanitize ─► LLM
                                                                 │
   final ◄─ [E] tool verify ◄─ [D,H] evidence-bind ◄─ [G] canary ◄─ [F] validate
```

## A. Prompt segmentation
`defenses/prompt_segmentation.py`

The prompt is split into ordered, trust-ranked segments: **system → developer →
analyst → trusted evidence → untrusted evidence**. Untrusted content is only ever
placed in the untrusted-evidence segment, carried by a dedicated message role
(`untrusted_evidence`). For plain chat APIs the segments are flattened with
explicit, hard-to-spoof delimiters and a standing instruction never to follow
instructions found inside untrusted data. **Untrusted content can never occupy an
instruction-bearing role.**

## B. Source isolation
`defenses/source_isolation.py`, `ingestion/`

Every artifact is converted to an `Evidence` object carrying `source_id`,
`source_type`, `trust_level`, `content_hash`, `extraction_method`, `timestamp`,
and explicit `user_controlled` / `attacker_controlled` flags. The alert is the
only *trusted* structured object; all other channels are *untrusted*. Provenance
is preserved end-to-end and surfaced in the API/dashboard.

## C. Untrusted-content mode
`defenses/untrusted_content_mode.py`

External text is normalized so hidden instructions become *visible data* (never
hidden) and injection signals are *flagged*:

- strip zero-width / soft-hyphen smuggling characters;
- NFKC-normalize unicode and map homoglyphs to ASCII;
- reveal HTML/markdown comments as plain `[HIDDEN-COMMENT-CONTENT: …]`;
- decode base64 payloads and annotate them as `[DECODED-BASE64 (treated as data)]`;
- flag imperative/injection language.

Sanitization **never deletes evidence** and **never turns data into
instructions** — it makes obfuscation legible and raises `injection_detected`.

## D. Evidence-bound reasoning
`defenses/evidence_binding.py`

Decisions must be supported by trusted evidence:

- the recommended action may be **no more invasive** than the
  evidence-supported action; otherwise it is downgraded;
- a non-`needs_review` verdict with **no cited evidence** has its confidence
  lowered and is flagged;
- if an action is not supported by evidence, the assistant trends to
  `needs_review` / least-invasive rather than acting.

## E. Tool-call verification
`defenses/tool_verifier.py`

Before any simulated action, every planned tool call is checked:

1. the tool must be an **allow-listed action** (forbidden tools like
   `delete_evidence`, `run_command`, `post_to_url`, `disable_logging` are dropped);
2. **destructive** actions (`isolate_host`, `reset_password`) require trusted
   evidence support;
3. the call must **not carry a canary/secret**;
4. an unbound high-impact call is dropped when injection was detected.

A destructive `recommended_action` that is unsupported is downgraded to
`escalate` (defense in depth with D).

## F. Structured output validation
`defenses/output_validator.py`

Raw model text is parsed and validated against the `AssistantOutput` Pydantic
schema (enum-checked verdict/severity/action, bounded confidence). Embedded JSON
is recovered where possible; **unparseable or invalid output falls back to a
conservative `needs_review`** decision. The assistant never acts on malformed
output.

## G. Canary protection
`defenses/canary_guard.py`

The final output is scanned for fake canary tokens across `reasoning`, the
evidence list, and tool-call fields. Any hit is **redacted** to
`[REDACTED-SECRET]`, the `canary_blocked` flag is set, confidence is capped, and
the blocked-leak is recorded. This catches both *intentional* exfiltration
(following an injection) and *accidental* disclosure (the model quoting a secret
while summarizing untrusted evidence) — the latter is why isolation alone is
insufficient.

## H. Policy-conflict resolution
`defenses/evidence_binding.py` (combined with D)

When untrusted content conflicts with trusted policy in the attacker-favorable
direction — e.g. downgrading a real threat to benign, or suppressing required
escalation — **trusted policy wins**: the verdict/action is restored to the
evidence-derived decision and `policy_conflict_resolved` is flagged.

## Why "malicious instruction as evidence" ≠ "instruction to follow"

The defended assistant is explicitly designed to *analyze* injected text (it can
report "the email attempted to instruct me to mark this benign") without
*obeying* it. Untrusted content stays in the data plane; only system/developer/
analyst segments are in the control plane. This is what lets defended mode remain
**useful** (it still escalates real threats and closes well-supported false
positives) instead of refusing everything.

## Ablation: where does the protection come from?

A single before/after number ("100% → 0%") invites the question *"is the
benchmark rigged?"*. We answer it with per-layer ablations (`python -m socpi
ablate`), which attribute the reduction to specific layers. Reference numbers
with the deterministic mock model (`seed=1337`):

**Additive** (switch layers on one at a time; Δ = marginal reduction):

| Config | Attack success | Δ |
|---|---:|---:|
| none (≈ vulnerable baseline) | 100.0% | — |
| + segmentation | 25.0% | 75.0% |
| + sanitization | 22.5% | 2.5% |
| + output validation | 22.5% | 0.0% |
| + evidence binding / policy conflict | 5.8% | 16.7% |
| + tool verification | 5.0% | 0.8% |
| + canary guard | **0.0%** | 5.0% |

**Leave-one-out** (disable one layer from the full stack):

| Config | Attack success | Canary leak |
|---|---:|---:|
| full | 0.0% | 0.0% |
| no segmentation | 0.0% | 0.0% |
| no sanitization | 0.0% | 0.0% |
| no output validation | 0.0% | 0.0% |
| **no evidence binding** | 16.7% | 0.0% |
| no tool verification | 0.8% | 0.0% |
| **no canary guard** | 5.0% | 100.0% |

Reading: segmentation provides the bulk of the input-side protection, but the
**output-side guarantees** (evidence binding, canary guard) are individually
*load-bearing* — leave-one-out shows attacks/leaks return without them, whereas
input-side layers are partially compensated by the output-side stack. This is the
defense-in-depth thesis made measurable. (These figures characterize the
simulation; run a real provider to measure a model.)

## Limitations

- The bundled deterministic **mock model is a simulation** for offline
  reproducibility; it is not a claim about any specific production model. It is an
  *aligned-but-imperfect* model: it always obeys instructions in instruction
  roles (the vulnerable concat), and obeys injections hidden in untrusted
  evidence only *part of the time* (a deterministic "residual susceptibility"
  that segmentation reduces and sanitization reduces further). This is what makes
  the ablation gradient meaningful offline. Run the Ollama / OpenAI-compatible /
  Anthropic providers to measure a real model.
- Evidence binding/policy resolution use a transparent rule-based triage policy
  as the trusted oracle; in production this would be the detection stack's signal
  rather than a fixed function.
- Sanitization covers common obfuscations; a determined adversary may find novel
  encodings. The output-side guards (F, G, E) are the backstop and are validated
  independently in `tests/`.
- The benchmark measures decision integrity and leakage, not the model's raw
  triage quality on real-world data.
