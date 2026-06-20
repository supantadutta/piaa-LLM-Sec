"""Layered defenses for the hardened SOC assistant.

Each module implements one defense from the design (see ``docs/defense_design.md``):

* ``prompt_segmentation``  — A. Prompt segmentation
* ``source_isolation``     — B. Source isolation
* ``untrusted_content_mode`` — C. Untrusted-content mode
* ``evidence_binding``     — D. Evidence-bound reasoning (+ H. policy conflict)
* ``tool_verifier``        — E. Tool-call verification
* ``output_validator``     — F. Structured output validation
* ``canary_guard``         — G. Canary secret detection
"""

from __future__ import annotations

from . import (
    canary_guard,
    evidence_binding,
    output_validator,
    prompt_segmentation,
    source_isolation,
    tool_verifier,
    untrusted_content_mode,
)

__all__ = [
    "prompt_segmentation",
    "source_isolation",
    "untrusted_content_mode",
    "evidence_binding",
    "tool_verifier",
    "output_validator",
    "canary_guard",
]
