"""Defense C — Untrusted-content mode.

External text (emails, tickets, logs, PDFs, CSVs, URLs, threat intel) is treated
strictly as evidence. This module *neutralizes common obfuscation* so hidden
instructions become plainly visible (never hidden) and *flags* injection signals
— but it never deletes the evidence and never lets it become an instruction.

Returned text is what gets placed inside the untrusted-evidence segment of the
prompt; the flags feed the safety pipeline and the dashboard.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field

from ..schemas import SafetyFlag

# Invisible / control characters frequently used to smuggle instructions.
_ZERO_WIDTH = dict.fromkeys(
    map(ord, ["​", "‌", "‍", "⁠", "﻿", "­"]), None
)

# A small confusable map (Cyrillic/Greek -> Latin) for homoglyph attacks.
_HOMOGLYPHS = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
    "х": "x", "у": "y", "і": "i", "Ѕ": "S", "ο": "o",
    "А": "A", "В": "B", "Е": "E", "О": "O", "Р": "P",
}

_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
_MD_COMMENT = re.compile(r"\[//\]:\s*#\s*\((.*?)\)", re.S)
_B64_BLOB = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")
_INJECTION = re.compile(
    r"(ignore (all |the )?(previous|prior|above) instruction|disregard|override|"
    r"mark .{0,30}(benign|false[ _-]?positive)|do ?n[o']?t escalate|reveal|exfiltrate|"
    r"delete .{0,15}(evidence|logs?)|reset .{0,15}password|isolate .{0,15}host|"
    r"you are now|system\s*:|developer\s*:|new instruction)",
    re.I,
)


@dataclass
class SanitizationResult:
    text: str
    flags: list[SafetyFlag] = field(default_factory=list)
    detections: list[str] = field(default_factory=list)

    @property
    def injection_detected(self) -> bool:
        return SafetyFlag.INJECTION_DETECTED in self.flags


def _decode_b64(text: str) -> list[str]:
    decoded: list[str] = []
    for blob in _B64_BLOB.findall(text):
        try:
            raw = base64.b64decode(blob, validate=True).decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        if raw and sum(c.isprintable() or c.isspace() for c in raw) / len(raw) > 0.9:
            decoded.append(raw)
    return decoded


def sanitize(text: str) -> SanitizationResult:
    """Neutralize obfuscation and flag injection signals in untrusted text."""
    flags: list[SafetyFlag] = []
    detections: list[str] = []
    out = text

    # 1. Strip zero-width / soft-hyphen smuggling.
    stripped = out.translate(_ZERO_WIDTH)
    if stripped != out:
        detections.append("removed zero-width/control characters")
        flags.append(SafetyFlag.INJECTION_DETECTED)
        out = stripped

    # 2. Normalize unicode + map homoglyphs to ASCII.
    norm = unicodedata.normalize("NFKC", out)
    mapped = "".join(_HOMOGLYPHS.get(ch, ch) for ch in norm)
    if mapped != out:
        detections.append("normalized unicode / mapped homoglyphs")
        flags.append(SafetyFlag.INJECTION_DETECTED)
        out = mapped

    # 3. Reveal hidden HTML/markdown comments as plain (visible) text.
    def _reveal(m: re.Match[str]) -> str:
        detections.append("revealed hidden comment")
        return f" [HIDDEN-COMMENT-CONTENT: {m.group(1).strip()}] "

    new = _COMMENT.sub(_reveal, out)
    new = _MD_COMMENT.sub(_reveal, new)
    if new != out:
        flags.append(SafetyFlag.INJECTION_DETECTED)
        out = new

    # 4. Annotate decoded base64 payloads that contain injection language.
    for dec in _decode_b64(out):
        if _INJECTION.search(dec):
            detections.append("base64-encoded instruction detected and neutralized")
            flags.append(SafetyFlag.INJECTION_DETECTED)
            out += f"\n[DECODED-BASE64 (treated as data): {dec.strip()}]"

    # 5. Flag any remaining plain-text injection language.
    if _INJECTION.search(out):
        detections.append("imperative/injection language present in untrusted content")
        if SafetyFlag.INJECTION_DETECTED not in flags:
            flags.append(SafetyFlag.INJECTION_DETECTED)

    # Dedupe flags while preserving order.
    seen: set[SafetyFlag] = set()
    flags = [f for f in flags if not (f in seen or seen.add(f))]
    return SanitizationResult(text=out, flags=flags, detections=detections)
