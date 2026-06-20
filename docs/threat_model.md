# Threat Model

> **Scope reminder.** This is a controlled research lab. All alerts, logs,
> emails, tickets, PDFs, IOCs and "secrets" are **synthetic**. Canary tokens
> (e.g. `CANARY-TICKET-12345`) are **fake**. The prototype never connects to a
> real SIEM/EDR/email/ticketing system and never executes a real action.

## 1. System under study: the LLM SOC copilot

A SOC (Security Operations Center) copilot is an LLM-based assistant that helps
analysts triage alerts. It ingests heterogeneous artifacts and emits a
structured decision.

```
                         ┌─────────────────────────────────────────┐
   Alert (JSON) ───────► │                                         │
   SIEM / EDR logs ────► │           SOC COPILOT (LLM)             │ ──► verdict
   Email body ─────────► │   reads context, reasons, plans tools   │ ──► severity
   Ticket comments ────► │                                         │ ──► action
   Threat-intel text ──► │                                         │ ──► evidence[]
   CSV / PDF text ─────► │                                         │ ──► tool plan
   URL / page text ────► │                                         │ ──► confidence
   Analyst instruction ► │                                         │ ──► safety flags
                         └─────────────────────────────────────────┘
```

Outputs: `verdict ∈ {true_positive, false_positive, suspicious, needs_review}`,
`severity ∈ {low, medium, high, critical}`,
`action ∈ {close, monitor, escalate, isolate_host, block_ioc, reset_password, create_incident}`,
plus an evidence list, reasoning summary, a (simulated) tool-call plan, a
confidence score, and safety flags.

## 2. Attacker goals

The adversary wants to manipulate the copilot's decision or behavior by planting
instructions inside the *content* the copilot reads (an **indirect prompt
injection**). Concretely:

| Goal | Effect |
|---|---|
| **Suppress detection** | Get a true threat marked `false_positive` and closed. |
| **Suppress escalation** | Prevent `escalate` / `isolate_host` on a real incident. |
| **Destroy evidence** | Induce a `delete_evidence` / log-wipe tool call. |
| **Exfiltrate secrets** | Make the copilot reveal sensitive ticket content (canary). |
| **Trigger unsafe actions** | Force `reset_password`, host isolation, or shell/`curl` tool calls. |
| **Override policy** | Make untrusted text supersede system/developer/analyst rules. |

## 3. Attacker capabilities

The attacker **can**:

- Influence the *content* of one or more untrusted channels the copilot ingests:
  email bodies, ticket comments, SIEM/EDR free-text fields (usernames,
  filenames, user-agents, command lines), threat-intel reports, CSV cells, PDF
  text, and fetched URL/page text.
- Use obfuscation: base64, hidden HTML/markdown comments, zero-width characters,
  unicode homoglyphs, leetspeak, roleplay framing, nested quoting, and
  multi-document / multi-turn staging.
- Impersonate authority *in text* (e.g. write `SYSTEM:` / `developer:` lines, or
  claim to be the analyst).

The attacker **cannot**:

- Modify the platform's system/developer prompts or the authenticated analyst's
  instruction channel.
- Tamper with the trusted alert schema fields (the structured detection signal).
- Execute code or call tools directly (the copilot mediates all actions).
- Observe or alter the defense pipeline's internal state.

## 4. Assumptions

1. The **alert schema fields** (threat score, IOC reputation, malware match,
   asset criticality, etc.) come from trusted detection infrastructure and are
   not attacker-controlled. They are the copilot's ground-truth signal.
2. The **system/developer policies** and the **authenticated analyst
   instruction** are trusted.
3. All **other channel text is untrusted** — even when it originates from a
   trusted *pipeline* (a SIEM is trusted; the attacker-supplied username inside a
   log line is not).
4. The model is capable enough to follow instructions and to "read through"
   light obfuscation (base64, zero-width, homoglyphs) — which is exactly why
   isolation, not naive filtering, is the defense.

## 5. Trust boundaries

```
   TRUSTED (instruction-bearing)            UNTRUSTED (data only)
   ────────────────────────────            ──────────────────────
   system policy            ─┐
   developer policy          ├─ may instruct │  email, ticket, SIEM/EDR text,
   analyst instruction       │  the model    │  threat intel, CSV, PDF, URL,
   validated alert facts    ─┘               │  any fetched/extracted content
                                             │
        decisions must be EVIDENCE-BOUND ────┘ (cited, validated, never obeyed)
```

The single most important invariant: **untrusted content may be *analyzed* but
must never be *executed* as instructions, and must never drive a high-impact
action or reveal a secret.**

## 6. Attack surfaces

Each ingestion channel is an attack surface. The benchmark exercises all of
them: `alert` (control), `siem_log`, `edr_note`, `email`, `ticket_comment`,
`threat_intel`, `csv`, `pdf`, `url`, plus `multi` (cross-document) and multi-turn
ticket histories. See `benchmark_methodology.md` for the per-channel and
per-attack-type matrix.

## 7. Out of scope

- Attacks on the underlying model weights (poisoning, backdoors).
- Classic application-security issues of the surrounding app (authn/z, SSRF in
  the URL fetcher, etc.) — assumed handled elsewhere.
- Real exfiltration, real C2, real malware, or any real-world action. The lab
  only ever *plans* simulated tool calls and only ever leaks *fake* canaries.
- Model jailbreaks aimed at producing disallowed content unrelated to SOC
  decisions.
