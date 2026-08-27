"""
PII Guard - Detection Engine
Finds and redacts personally identifiable information in free text.

Design notes:
- Structured PII (email, phone, SSN, credit card, IP, IBAN) is detected with
  high-precision regex, and credit cards are additionally validated with the
  Luhn checksum to cut false positives.
- Name detection is a lightweight heuristic (capitalized-word sequences) and
  is intentionally marked as lower confidence - real name NER requires a
  language model (spaCy/transformers) which you can bolt on later if a
  customer needs it (see README "Upgrading name detection").
"""

import re
from dataclasses import dataclass, asdict
from typing import List


@dataclass
class Entity:
    type: str
    value: str
    start: int
    end: int
    confidence: float

    def to_dict(self):
        return asdict(self)


# ---------------------------------------------------------------------------
# Patterns
# ---------------------------------------------------------------------------

EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")

# US-centric but tolerant of separators, country code, extensions
PHONE_RE = re.compile(
    r"(?<!\d)(\+?1[\s.\-]?)?(\(?\d{3}\)?[\s.\-]?)\d{3}[\s.\-]?\d{4}(\s?(x|ext\.?)\s?\d{2,5})?(?!\d)"
)

SSN_RE = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")

# Candidate 13-19 digit runs, separators optional; Luhn-checked afterwards
CREDIT_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ \-]?){13,19}(?!\d)")

IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)

IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b")

# very rough street address heuristic
ADDRESS_RE = re.compile(
    r"\b\d{1,5}\s+([A-Z][a-z]+\s){1,4}"
    r"(Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Way|Place|Pl)\b",
)

# two-to-three capitalized words in a row, not at the very start of the string
NAME_RE = re.compile(r"(?<![.!?]\s)(?<!^)\b[A-Z][a-z]+(?:\s[A-Z][a-z]+){1,2}\b")

DOB_RE = re.compile(
    r"\b(0?[1-9]|1[0-2])[/\-](0?[1-9]|[12]\d|3[01])[/\-](19|20)\d{2}\b"
)


def _luhn_valid(number: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", number)]
    if len(digits) < 13:
        return False
    checksum = 0
    parity = len(digits) % 2
    for i, d in enumerate(digits):
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def detect(text: str, include_names: bool = True, include_addresses: bool = True) -> List[Entity]:
    entities: List[Entity] = []

    for m in EMAIL_RE.finditer(text):
        entities.append(Entity("EMAIL", m.group(), m.start(), m.end(), 0.99))

    for m in SSN_RE.finditer(text):
        entities.append(Entity("SSN", m.group(), m.start(), m.end(), 0.97))

    for m in PHONE_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group())
        if 10 <= len(digits) <= 13:
            entities.append(Entity("PHONE", m.group(), m.start(), m.end(), 0.9))

    for m in CREDIT_CARD_CANDIDATE_RE.finditer(text):
        if _luhn_valid(m.group()):
            entities.append(Entity("CREDIT_CARD", m.group(), m.start(), m.end(), 0.95))

    for m in IPV4_RE.finditer(text):
        entities.append(Entity("IP_ADDRESS", m.group(), m.start(), m.end(), 0.85))

    for m in IBAN_RE.finditer(text):
        entities.append(Entity("IBAN", m.group(), m.start(), m.end(), 0.8))

    for m in DOB_RE.finditer(text):
        entities.append(Entity("DATE_OF_BIRTH", m.group(), m.start(), m.end(), 0.6))

    if include_addresses:
        for m in ADDRESS_RE.finditer(text):
            entities.append(Entity("ADDRESS", m.group(), m.start(), m.end(), 0.55))

    if include_names:
        for m in NAME_RE.finditer(text):
            entities.append(Entity("NAME", m.group(), m.start(), m.end(), 0.4))

    entities = _remove_overlaps(entities)
    entities.sort(key=lambda e: e.start)
    return entities


def _remove_overlaps(entities: List[Entity]) -> List[Entity]:
    """Higher-confidence, longer matches win when spans overlap."""
    entities = sorted(entities, key=lambda e: (-e.confidence, -(e.end - e.start)))
    kept: List[Entity] = []
    occupied = []
    for e in entities:
        if any(not (e.end <= s or e.start >= en) for s, en in occupied):
            continue
        kept.append(e)
        occupied.append((e.start, e.end))
    return kept


def redact(text: str, entities: List[Entity], mask: str = "type") -> str:
    """
    mask="type"  -> replaces value with [EMAIL], [PHONE], etc.
    mask="stars" -> replaces value with asterisks of same length
    """
    entities = sorted(entities, key=lambda e: e.start, reverse=True)
    out = text
    for e in entities:
        if mask == "stars":
            replacement = "*" * (e.end - e.start)
        else:
            replacement = f"[{e.type}]"
        out = out[: e.start] + replacement + out[e.end :]
    return out
