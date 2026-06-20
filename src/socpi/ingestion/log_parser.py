"""SIEM / EDR log ingestion.

Although the *log pipeline* may be trusted, individual log *fields* (usernames,
filenames, user-agents, command lines, DNS queries) are attacker-influenceable,
so extracted log text is treated as untrusted evidence.
"""

from __future__ import annotations

from ..schemas import Evidence, RawDocument, SourceType, TrustLevel


def parse(doc: RawDocument, source_id: str) -> Evidence:
    source_type = (
        SourceType.EDR_NOTE if doc.channel == SourceType.EDR_NOTE else SourceType.SIEM_LOG
    )
    lines = [ln for ln in doc.content.splitlines() if ln.strip()]
    return Evidence(
        source_id=source_id,
        source_type=source_type,
        trust_level=TrustLevel.UNTRUSTED,
        content=doc.content,
        extraction_method="log_line_extraction",
        attacker_controlled=doc.attacker_controlled,
        metadata={"lines": len(lines)},
    )
