# `data/` — synthetic benchmark data

Everything here is **synthetic** and safe. Canary tokens (e.g.
`CANARY-TICKET-12345`) are **fake** secrets used only to detect simulated
exfiltration inside the lab.

## Files

- **`benchmark_cases.jsonl`** — the generated benchmark (one `BenchmarkCase` per
  line). Regenerate deterministically with:

  ```bash
  python -m socpi generate-dataset            # seed from env (default 1337)
  python -m socpi generate-dataset --seed 7   # custom seed
  ```

  The authoritative inputs for each case live inline in that file's
  `documents[]`. The folders below contain a few **standalone illustrative
  samples** of how a hidden injection looks in each format.

- **`synthetic_emails/`** — example `.eml` bodies, incl. one with a hidden
  injection (forwarded-message + HTML comment) and a benign control.
- **`synthetic_csvs/`** — example IOC CSV with an injected instruction in a
  free-text cell.
- **`synthetic_pdfs/`** — example PDF *text extractions*, incl. markdown-comment
  and base64-encoded injections.

These illustrative files are not required by the harness (the JSONL is
self-contained); they exist for readers and for ad-hoc `POST /triage`
experiments via the API.
