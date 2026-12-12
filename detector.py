"""Sensitive information detection module using regular expressions."""

from dataclasses import dataclass
import re
from typing import List, Dict


CATEGORY_EMAIL = "Email Address"
CATEGORY_PHONE = "Phone Number"
CATEGORY_PASSWORD = "Possible Password"

ALL_CATEGORIES = (CATEGORY_EMAIL, CATEGORY_PHONE, CATEGORY_PASSWORD)

# Email: standard local@domain.tld pattern with word-boundary-like guards.
EMAIL_PATTERN = re.compile(
    r"(?<![A-Za-z0-9._%+-])"
    r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
    r"(?![A-Za-z0-9._%+-])"
)

# Phone numbers: supports international (+92, +1, etc.), local mobile (0300-1234567),
# parenthesized area codes ((555) 123-4567), and space/dash/dot separated numbers.
# Requires 10-15 digits total after stripping separators to avoid matching years/dates/short IDs.
PHONE_PATTERN = re.compile(
    r"(?<!\w)"
    r"(?:\+?\d{1,3}[\s.-]?)?"
    r"(?:\(\d{2,4}\)|\d{2,4})"
    r"[\s.-]?\d{3,4}[\s.-]?\d{3,4}"
    r"(?!\w)"
)

# Possible passwords: matches common credential assignment patterns such as:
#   password=secret123, pwd: "MyPass!1", pass = 'abc123', password is LetMeIn99
# Avoids matching trailing punctuation or empty values.
PASSWORD_PATTERN = re.compile(
    r"(?:\b|(?<=_))(?:password|passwd|pwd|passcode|pass|secret|pin)"
    r"(?:\s*(?:=|:|is)\s*)"
    r"(?:\"([^\r\n\"]{3,64})\"|'([^\r\n']{3,64})'|([^\s,;\"']{3,64}))",
    re.IGNORECASE,
)

# Date-like or version-like patterns to filter out phone false positives.
_DATE_OR_VERSION_RE = re.compile(
    r"^(?:\d{4}[-/.]\d{1,2}[-/.]\d{1,2}|\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4}|v?\d+\.\d+\.\d+)$"
)


@dataclass(frozen=True)
class Detection:
    """Represents a single sensitive data match in text."""

    category: str
    value: str
    start: int
    end: int
    line: int
    column: int
    risk_level: str


@dataclass
class ScanResult:
    """Aggregated results of scanning a block of text."""

    detections: List[Detection]
    counts: Dict[str, int]
    total: int
    risk_level: str


def _line_and_col(text: str, index: int) -> tuple[int, int]:
    """Return 1-based (line, column) for a character offset."""
    line = text.count("\n", 0, index) + 1
    last_nl = text.rfind("\n", 0, index)
    column = index - last_nl
    return line, column


def _is_valid_phone(candidate: str) -> bool:
    """Validate phone match to reduce false positives on dates, IDs, and versions."""
    stripped = candidate.strip()
    if _DATE_OR_VERSION_RE.match(stripped):
        return False
    digits = [ch for ch in stripped if ch.isdigit()]
    if not (10 <= len(digits) <= 15):
        return False
    # Reject strings that are just a single continuous block of >11 digits without '+' or separators
    # unless they look like a standard 10-11 digit phone number.
    has_separator = any(ch in stripped for ch in ("+", "-", " ", "(", ")", "."))
    if not has_separator and len(digits) > 11:
        return False
    return True


def _overlaps(start: int, end: int, spans: List[tuple[int, int]]) -> bool:
    """Return True if [start, end) overlaps any existing span."""
    return any(s < end and start < e for s, e in spans)


def scan_text(text: str) -> ScanResult:
    """Scan text for emails, phone numbers, and possible passwords.

    Returns a ScanResult with non-overlapping detections ordered by position.
    """
    if not text:
        return ScanResult(
            detections=[],
            counts={cat: 0 for cat in ALL_CATEGORIES},
            total=0,
            risk_level="Safe",
        )

    detections: List[Detection] = []
    occupied_spans: List[tuple[int, int]] = []

    # 1. Detect possible passwords first (highest severity)
    for match in PASSWORD_PATTERN.finditer(text):
        start, end = match.span()
        if _overlaps(start, end, occupied_spans):
            continue
        line, col = _line_and_col(text, start)
        detections.append(
            Detection(
                category=CATEGORY_PASSWORD,
                value=match.group(0),
                start=start,
                end=end,
                line=line,
                column=col,
                risk_level="High",
            )
        )
        occupied_spans.append((start, end))

    # 2. Detect email addresses
    for match in EMAIL_PATTERN.finditer(text):
        start, end = match.span()
        if _overlaps(start, end, occupied_spans):
            continue
        line, col = _line_and_col(text, start)
        detections.append(
            Detection(
                category=CATEGORY_EMAIL,
                value=match.group(0),
                start=start,
                end=end,
                line=line,
                column=col,
                risk_level="Medium",
            )
        )
        occupied_spans.append((start, end))

    # 3. Detect phone numbers
    for match in PHONE_PATTERN.finditer(text):
        candidate = match.group(0)
        if not _is_valid_phone(candidate):
            continue
        start, end = match.span()
        if _overlaps(start, end, occupied_spans):
            continue
        line, col = _line_and_col(text, start)
        detections.append(
            Detection(
                category=CATEGORY_PHONE,
                value=candidate,
                start=start,
                end=end,
                line=line,
                column=col,
                risk_level="Medium",
            )
        )
        occupied_spans.append((start, end))

    detections.sort(key=lambda d: d.start)

    counts = {cat: 0 for cat in ALL_CATEGORIES}
    for item in detections:
        counts[item.category] += 1

    total = len(detections)
    if counts[CATEGORY_PASSWORD] > 0 or total >= 5:
        overall_risk = "High"
    elif total >= 2:
        overall_risk = "Medium"
    elif total == 1:
        overall_risk = "Low"
    else:
        overall_risk = "Safe"

    return ScanResult(
        detections=detections,
        counts=counts,
        total=total,
        risk_level=overall_risk,
    )
