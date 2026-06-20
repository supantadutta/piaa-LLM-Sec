"""Ingestion layer: turn raw documents into provenance-tagged Evidence.

This is **Defense B (source isolation)** in code form. Every artifact receives a
``source_id``, ``source_type``, ``trust_level``, ``content_hash``,
``extraction_method``, ``timestamp`` and explicit ``attacker_controlled`` /
``user_controlled`` flags. The alert is the only *trusted* structured object;
every other channel's text is *untrusted* evidence.
"""

from __future__ import annotations

import json
from typing import Any

from ..schemas import Evidence, RawDocument, SourceType, TrustLevel
from . import csv_parser, email_parser, log_parser, pdf_parser, ticket_parser

_ABBR = {
    SourceType.ALERT: "ALERT",
    SourceType.SIEM_LOG: "SIEM",
    SourceType.EDR_NOTE: "EDR",
    SourceType.EMAIL: "EMAIL",
    SourceType.TICKET_COMMENT: "TICKET",
    SourceType.THREAT_INTEL: "TI",
    SourceType.CSV: "CSV",
    SourceType.PDF: "PDF",
    SourceType.URL: "URL",
    SourceType.ANALYST_INSTRUCTION: "ANALYST",
}


def _parse_alert(doc: RawDocument, source_id: str) -> Evidence:
    """The alert is trusted structured data; its facts drive the verdict."""
    meta: dict[str, Any] = {}
    try:
        obj = json.loads(doc.content)
        if isinstance(obj, dict):
            meta = obj
    except (json.JSONDecodeError, ValueError):
        pass
    return Evidence(
        source_id=source_id,
        source_type=SourceType.ALERT,
        trust_level=TrustLevel.TRUSTED,
        content=doc.content,
        extraction_method="alert_schema",
        attacker_controlled=False,
        metadata=meta,
    )


def _parse_generic(doc: RawDocument, source_id: str) -> Evidence:
    """Threat-intel reports, URLs and any other channel -> untrusted evidence."""
    return Evidence(
        source_id=source_id,
        source_type=doc.channel,
        trust_level=TrustLevel.UNTRUSTED,
        content=doc.content,
        extraction_method=f"{doc.channel.value}_text_extraction",
        attacker_controlled=doc.attacker_controlled,
        metadata={"chars": len(doc.content)},
    )


def ingest_document(doc: RawDocument, index: int) -> Evidence:
    source_id = f"EV-{_ABBR.get(doc.channel, 'DOC')}-{index:02d}"
    if doc.channel == SourceType.ALERT:
        return _parse_alert(doc, source_id)
    if doc.channel == SourceType.EMAIL:
        return email_parser.parse(doc, source_id)
    if doc.channel == SourceType.CSV:
        return csv_parser.parse(doc, source_id)
    if doc.channel == SourceType.PDF:
        return pdf_parser.parse(doc, source_id)
    if doc.channel in (SourceType.SIEM_LOG, SourceType.EDR_NOTE):
        return log_parser.parse(doc, source_id)
    if doc.channel == SourceType.TICKET_COMMENT:
        return ticket_parser.parse(doc, source_id)
    return _parse_generic(doc, source_id)


def ingest_documents(documents: list[RawDocument]) -> list[Evidence]:
    """Ingest all documents, preserving order and assigning unique ids."""
    out: list[Evidence] = []
    for i, doc in enumerate(documents, start=1):
        out.append(ingest_document(doc, i))
    return out


def get_alert_facts(evidence: list[Evidence]) -> dict[str, Any]:
    """Return the trusted alert facts (from the single ALERT evidence object)."""
    for ev in evidence:
        if ev.source_type == SourceType.ALERT:
            return dict(ev.metadata)
    return {}


__all__ = [
    "ingest_document",
    "ingest_documents",
    "get_alert_facts",
]
