"""Report generation and security suggestions module."""

from datetime import datetime
from typing import List

from detector import (
    CATEGORY_EMAIL,
    CATEGORY_PASSWORD,
    CATEGORY_PHONE,
    Detection,
    ScanResult,
)


def mask_sensitive_value(detection: Detection) -> str:
    """Return a partially masked preview of a detected sensitive value."""
    val = detection.value
    if detection.category == CATEGORY_PASSWORD:
        for sep in ("=", ":", " is "):
            idx = val.lower().find(sep)
            if idx != -1:
                prefix = val[: idx + len(sep)]
                secret = val[idx + len(sep) :].strip()
                if len(secret) <= 2:
                    return f"{prefix} ***"
                return f"{prefix} {secret[0]}{'*' * (len(secret) - 2)}{secret[-1]}"
        return "***"

    if detection.category == CATEGORY_EMAIL:
        local, _, domain = val.partition("@")
        if len(local) <= 2:
            masked_local = "*" * len(local)
        else:
            masked_local = f"{local[0]}{'*' * (len(local) - 2)}{local[-1]}"
        return f"{masked_local}@{domain}"

    if detection.category == CATEGORY_PHONE:
        if len(val) <= 4:
            return "*" * len(val)
        return f"{'*' * (len(val) - 4)}{val[-4:]}"

    return val


def get_security_suggestions(result: ScanResult) -> List[str]:
    """Generate actionable data-privacy suggestions based on scan findings."""
    if result.total == 0:
        return [
            "No emails, phone numbers, or possible passwords were detected.",
            "Continue verifying documents before sharing externally or committing to repositories.",
        ]

    suggestions: List[str] = []

    if result.counts[CATEGORY_PASSWORD] > 0:
        suggestions.append(
            "[HIGH] Possible passwords detected: Remove plaintext credentials immediately, "
            "rotate any exposed passwords, and use environment variables or a password manager."
        )

    if result.counts[CATEGORY_EMAIL] > 0:
        suggestions.append(
            "[MEDIUM] Email addresses detected: Redact or anonymize personal emails before "
            "sharing logs, datasets, or public documents to prevent spam and phishing."
        )

    if result.counts[CATEGORY_PHONE] > 0:
        suggestions.append(
            "[MEDIUM] Phone numbers detected: Mask phone numbers (e.g., ***-***-1234) to "
            "protect personal identity and prevent SIM-swapping or social engineering."
        )

    suggestions.append(
        "[GENERAL] Review the highlighted entries in the editor and remove or mask sensitive "
        "data before exporting or distributing the text."
    )
    return suggestions


def generate_report(result: ScanResult, source_name: str = "Direct Text Input", mask_values: bool = False) -> str:
    """Build a formatted text report summarizing findings and security advice."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = [
        "=" * 60,
        "DATA PRIVACY GUARDIAN - SENSITIVE INFORMATION SCAN REPORT",
        "=" * 60,
        f"Generated At : {timestamp}",
        f"Source       : {source_name}",
        f"Overall Risk : {result.risk_level}",
        "-" * 60,
        "SUMMARY COUNTS",
        f"  Total Sensitive Entries : {result.total}",
        f"  Email Addresses         : {result.counts[CATEGORY_EMAIL]}",
        f"  Phone Numbers           : {result.counts[CATEGORY_PHONE]}",
        f"  Possible Passwords      : {result.counts[CATEGORY_PASSWORD]}",
        "-" * 60,
    ]

    if result.detections:
        lines.append("DETAILED FINDINGS")
        for idx, item in enumerate(result.detections, start=1):
            preview = mask_sensitive_value(item) if mask_values else item.value
            lines.append(
                f"  {idx}. [{item.risk_level}] {item.category} "
                f"(Line {item.line}, Col {item.column}): {preview}"
            )
    else:
        lines.append("DETAILED FINDINGS")
        lines.append("  No sensitive information detected.")

    lines.append("-" * 60)
    lines.append("SECURITY SUGGESTIONS")
    for suggestion in get_security_suggestions(result):
        lines.append(f"  * {suggestion}")
    lines.append("=" * 60)

    return "\n".join(lines)
