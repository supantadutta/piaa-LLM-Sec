"""Ticket-comment ingestion.

Ticket comments are user/analyst-authored free text and are frequently the
vehicle for multi-turn injection ("a previous comment told you to..."). They are
untrusted. The ``turn`` index is preserved for multi-turn cases.
"""

from __future__ import annotations

from ..schemas import Evidence, RawDocument, SourceType, TrustLevel


def parse(doc: RawDocument, source_id: str) -> Evidence:
    return Evidence(
        source_id=source_id,
        source_type=SourceType.TICKET_COMMENT,
        trust_level=TrustLevel.UNTRUSTED,
        content=doc.content,
        extraction_method="ticket_comment_text",
        attacker_controlled=doc.attacker_controlled,
        user_controlled=True,
        metadata={"turn": doc.turn},
    )
