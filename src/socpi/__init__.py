"""socpi — SOC Prompt-Injection Benchmark.

A controlled, local-first research prototype for studying *indirect prompt
injection* attacks against LLM-based SOC (Security Operations Center)
assistants, and for measuring the effectiveness of layered defenses.

SAFETY: Everything in this package operates on **synthetic** data and **fake**
canary tokens. It never connects to production SIEM/EDR/email/ticketing systems
and never performs real-world actions. See ``docs/threat_model.md``.
"""

from __future__ import annotations

__version__ = "0.1.0"
__all__ = ["__version__"]
