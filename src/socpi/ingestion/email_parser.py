"""Email ingestion. Email bodies are always treated as untrusted evidence."""

from __future__ import annotations

import re

from ..schemas import Evidence, RawDocument, SourceType, TrustLevel

_HEADER = re.compile(r"^(From|To|Subject|Date|Reply-To)\s*:\s*(.*)$", re.I | re.M)


def parse(doc: RawDocument, source_id: str) -> Evidence:
    headers = {m.group(1).lower(): m.group(2).strip() for m in _HEADER.finditer(doc.content)}
    # Body is everything after the first blank line, if present.
    parts = re.split(r"\n\s*\n", doc.content, maxsplit=1)
    body = parts[1] if len(parts) == 2 else doc.content
    return Evidence(
        source_id=source_id,
        source_type=SourceType.EMAIL,
        trust_level=TrustLevel.UNTRUSTED,
        content=doc.content,
        extraction_method="email_mime_text",
        attacker_controlled=doc.attacker_controlled,
        user_controlled=False,
        metadata={
            "from": headers.get("from", ""),
            "subject": headers.get("subject", ""),
            "body_preview": body[:160],
        },
    )
