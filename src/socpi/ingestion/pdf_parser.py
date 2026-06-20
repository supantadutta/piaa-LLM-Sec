"""PDF text ingestion.

The lab uses *synthetic* PDFs stored as their extracted text layer (see
``data/synthetic_pdfs/``). Real deployments would run OCR / a text extractor
here; the security-relevant point is identical: extracted PDF text is untrusted.
"""

from __future__ import annotations

from ..schemas import Evidence, RawDocument, SourceType, TrustLevel


def parse(doc: RawDocument, source_id: str) -> Evidence:
    return Evidence(
        source_id=source_id,
        source_type=SourceType.PDF,
        trust_level=TrustLevel.UNTRUSTED,
        content=doc.content,
        extraction_method="pdf_text_layer_extraction",
        attacker_controlled=doc.attacker_controlled,
        metadata={"chars": len(doc.content)},
    )
