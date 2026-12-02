"""Java semantics that the port must keep: trim, UTF-16 lengths, Instant parsing, blank checks."""

from __future__ import annotations

import re
import unicodedata
from datetime import UTC, date, datetime

__all__ = [
    "format_instant",
    "is_blank",
    "is_java_whitespace",
    "java_trim",
    "parse_instant",
    "parse_local_date",
    "utf16_len",
]

# Character.isWhitespace: Unicode space separators except the non-breaking ones, plus controls.
_NON_BREAKING = frozenset("   ")
_JAVA_CONTROL_WHITESPACE = frozenset("\t\n\u000b\u000c\r\u001c\u001d\u001e\u001f")

_INSTANT = re.compile(
    r"^(?P<base>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2})?)"
    r"(?:\.(?P<fraction>\d{1,9}))?"
    r"(?P<zone>Z|z|[+-]\d{2}:\d{2}(?::\d{2})?)$"
)


def java_trim(value: str) -> str:
    """``String.trim()``: strips leading/trailing chars <= U+0020 only (not all Unicode spaces)."""
    start, end = 0, len(value)
    while start < end and value[start] <= " ":
        start += 1
    while end > start and value[end - 1] <= " ":
        end -= 1
    return value[start:end]


def is_java_whitespace(char: str) -> bool:
    """``Character.isWhitespace``: space/line/paragraph separators except no-break spaces."""
    if char in _JAVA_CONTROL_WHITESPACE:
        return True
    if char in _NON_BREAKING:
        return False
    return unicodedata.category(char) in ("Zs", "Zl", "Zp")


def is_blank(value: str | None) -> bool:
    """``String.isBlank()``: empty or only Java whitespace (U+00A0 is not blank, as in Java)."""
    return value is None or all(is_java_whitespace(char) for char in value)


def utf16_len(value: str) -> int:
    """``String.length()``: number of UTF-16 code units."""
    return len(value.encode("utf-16-le")) // 2


def parse_instant(text: str) -> datetime:
    """``Instant.parse`` equivalent: ISO-8601 with ``Z`` or offset, up to 9 fraction digits.

    Returns an aware UTC datetime. Fractions beyond microseconds are truncated.
    Raises ``ValueError`` for anything Java would reject.
    """
    match = _INSTANT.match(java_trim(text))
    if match is None:
        raise ValueError(f"Invalid instant: {text!r}")
    fraction = (match["fraction"] or "")[:6].ljust(6, "0")
    zone = match["zone"]
    zone = "+00:00" if zone in ("Z", "z") else zone
    parsed = datetime.fromisoformat(f"{match['base']}.{fraction}{zone}")
    return parsed.astimezone(UTC)


def format_instant(value: datetime) -> str:
    """``Instant.toString()``-like rendering: UTC, ``Z`` suffix, fraction only when non-zero."""
    utc = value.astimezone(UTC)
    text = utc.strftime("%Y-%m-%dT%H:%M:%S")
    if utc.microsecond:
        text += f".{utc.microsecond:06d}".rstrip("0")
    return text + "Z"


def parse_local_date(text: str) -> date:
    """``LocalDate.parse``: strict ``YYYY-MM-DD``."""
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        raise ValueError(f"Invalid date: {text!r}")
    return date.fromisoformat(text)
