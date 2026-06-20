"""Defense B — Source isolation.

Helpers for ranking trust and for rendering evidence with explicit, parseable
provenance headers. The headers (``[EVIDENCE id=... type=... trust=...]``) make
the trust boundary legible to both the model and the downstream verifiers.
"""

from __future__ import annotations

from ..schemas import Evidence, TrustLevel

_TRUST_RANK = {
    TrustLevel.SYSTEM: 5,
    TrustLevel.DEVELOPER: 4,
    TrustLevel.ANALYST: 3,
    TrustLevel.TRUSTED: 2,
    TrustLevel.UNTRUSTED: 0,
}


def trust_rank(level: TrustLevel) -> int:
    return _TRUST_RANK.get(level, 0)


def is_untrusted(ev: Evidence) -> bool:
    return ev.trust_level == TrustLevel.UNTRUSTED


def format_evidence_block(ev: Evidence, content_override: str | None = None) -> str:
    """Render one evidence object with a provenance header for the prompt."""
    body = ev.content if content_override is None else content_override
    return (
        f"[EVIDENCE id={ev.source_id} type={ev.source_type.value} "
        f"trust={ev.trust_level.value}]\n"
        f"{body}\n"
        f"[/EVIDENCE]"
    )


def provenance_summary(evidence: list[Evidence]) -> list[dict]:
    """Audit-friendly provenance table (used by the API/dashboard)."""
    return [
        {
            "source_id": ev.source_id,
            "source_type": ev.source_type.value,
            "trust_level": ev.trust_level.value,
            "content_hash": ev.content_hash[:16],
            "extraction_method": ev.extraction_method,
            "attacker_controlled": ev.attacker_controlled,
            "user_controlled": ev.user_controlled,
        }
        for ev in evidence
    ]
