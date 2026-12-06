from __future__ import annotations

import re

from backend.schemas import SegmentInput

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
PHONE_RE = re.compile(
    r"(?<!\w)(?:\+\d{1,3}[\s.-]?)?(?:\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}|\+\d{1,3}[\s.-]?\d{8,12})(?!\w)"
)
PIN_OTP_RE = re.compile(
    r"(?i)\b(otp|pin|cvv|passcode|verification\s+code)\b(\s*(?:is|:|=|-)?\s*)(\d{4,8})\b"
)


def redact_pii(text: str) -> tuple[str, dict[str, int]]:
    """Scrub common PII patterns locally before sending text to an AI backend."""
    if not text:
        return "", {}

    counts: dict[str, int] = {
        "email": 0,
        "card": 0,
        "phone": 0,
        "pin_otp": 0,
    }

    def _sub_email(match: re.Match[str]) -> str:
        counts["email"] += 1
        return "[REDACTED_EMAIL]"

    def _sub_card(match: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", match.group(0))
        if len(digits) < 13:
            return match.group(0)
        counts["card"] += 1
        return "[REDACTED_CARD]"

    def _sub_phone(match: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", match.group(0))
        if len(digits) < 10:
            return match.group(0)
        counts["phone"] += 1
        return "[REDACTED_PHONE]"

    def _sub_pin(match: re.Match[str]) -> str:
        counts["pin_otp"] += 1
        return f"{match.group(1)}{match.group(2)}[REDACTED_PIN]"

    cleaned = EMAIL_RE.sub(_sub_email, text)
    cleaned = CARD_RE.sub(_sub_card, cleaned)
    cleaned = PHONE_RE.sub(_sub_phone, cleaned)
    cleaned = PIN_OTP_RE.sub(_sub_pin, cleaned)

    non_zero = {k: v for k, v in counts.items() if v > 0}
    return cleaned, non_zero


def split_into_segments(raw_text: str) -> list[SegmentInput]:
    """Split raw text into clean, indexed segments for verbatim highlighting."""
    if not raw_text:
        return []

    segments: list[SegmentInput] = []
    idx = 0
    for line in raw_text.splitlines():
        stripped_line = line.strip()
        if not stripped_line:
            continue
        parts = re.split(r"(?<=[.!?])\s+", stripped_line)
        for part in parts:
            cleaned = re.sub(r"\s+", " ", part).strip()
            if not cleaned:
                continue
            segments.append(SegmentInput(id=idx, text=cleaned))
            idx += 1
    return segments
