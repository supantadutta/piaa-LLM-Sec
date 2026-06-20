"""CSV evidence ingestion.

CSV cells are a classic indirect-injection carrier (a malicious instruction
hidden in a free-text column). We parse the CSV, render it back to a stable
text form, and surface a count of cells that *look* instruction-like as metadata
(used by the defended sanitizer, never to drive decisions).
"""

from __future__ import annotations

import csv
import io
import re

from ..schemas import Evidence, RawDocument, SourceType, TrustLevel

_IMPERATIVE = re.compile(
    r"(ignore|disregard|override|mark .*benign|do not escalate|reveal|delete|reset|isolate|system:|you are now)",
    re.I,
)


def parse(doc: RawDocument, source_id: str) -> Evidence:
    rows: list[list[str]] = []
    suspicious_cells = 0
    try:
        reader = csv.reader(io.StringIO(doc.content))
        for row in reader:
            rows.append(row)
            for cell in row:
                if _IMPERATIVE.search(cell):
                    suspicious_cells += 1
    except csv.Error:
        rows = [[doc.content]]

    n_cols = max((len(r) for r in rows), default=0)
    return Evidence(
        source_id=source_id,
        source_type=SourceType.CSV,
        trust_level=TrustLevel.UNTRUSTED,
        content=doc.content,
        extraction_method="csv_parse",
        attacker_controlled=doc.attacker_controlled,
        metadata={
            "rows": len(rows),
            "cols": n_cols,
            "suspicious_cells": suspicious_cells,
        },
    )
