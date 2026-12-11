"""Java semantics that the port must keep: trim, UTF-16 lengths, blank checks and the
``java.time`` text forms (``Instant.parse``, ``Instant.toString()``, ``LocalDate.parse``).

The date helpers are exported publicly as :func:`eppclient.parse_instant`,
:func:`eppclient.format_instant` and :func:`eppclient.parse_local_date`.
Python ``datetime`` keeps microseconds and years 1..9999 only: digits after the sixth fraction
digit are truncated, and dates Java can hold outside that year range raise ``ValueError``.
"""

from __future__ import annotations

import re
import unicodedata
from datetime import UTC, date, datetime, timedelta, timezone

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

# DateTimeFormatter.ISO_INSTANT parsing: ASCII digits, case-insensitive T and Z, seconds required,
# 0..9 fraction digits after an optional point, offset Z or +HH:MM[:SS].
_INSTANT = re.compile(
    r"(?P<year>[0-9]{4})-(?P<month>[0-9]{2})-(?P<day>[0-9]{2})[Tt]"
    r"(?P<hour>[0-9]{2}):(?P<minute>[0-9]{2}):(?P<second>[0-9]{2})"
    r"(?:\.(?P<fraction>[0-9]{0,9}))?"
    r"(?:[Zz]|(?P<sign>[+-])(?P<offset_hours>[0-9]{2}):(?P<offset_minutes>[0-9]{2})"
    r"(?::(?P<offset_seconds>[0-9]{2}))?)"
)
_LOCAL_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_MAX_OFFSET_SECONDS = 18 * 3600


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
    """``Instant.parse`` (``DateTimeFormatter.ISO_INSTANT``) for the text exactly as given.

    Accepts ``YYYY-MM-DDTHH:MM:SS[.fraction]`` with ``Z`` or an offset ``+HH:MM[:SS]`` up to
    18 hours; ``T`` and ``Z`` in either case; 0 to 9 fraction digits after the point. As in Java,
    ``24:00:00`` is the start of the next day and the leap second ``23:59:60`` reads as
    ``23:59:59``. Surrounding whitespace is refused (callers trim first, as the Java code does).

    :returns: an aware UTC datetime; fraction digits beyond microseconds are truncated
    :raises ValueError: for any text Java refuses, and for instants outside years 1..9999
    """
    match = _INSTANT.fullmatch(text)
    if match is None:
        raise ValueError(f"Invalid instant: {text!r}")
    fraction = match["fraction"] or ""
    nanos = int(fraction.ljust(9, "0")) if fraction else 0
    hour, minute, second = int(match["hour"]), int(match["minute"]), int(match["second"])
    next_day = hour == 24 and minute == 0 and second == 0 and nanos == 0
    if next_day:
        hour = 0
    elif hour == 23 and minute == 59 and second == 60:
        second = 59
    offset = 0
    if match["sign"] is not None:
        offset_hours = int(match["offset_hours"])
        offset_minutes = int(match["offset_minutes"])
        offset_seconds = int(match["offset_seconds"] or 0)
        offset = offset_hours * 3600 + offset_minutes * 60 + offset_seconds
        if offset_minutes > 59 or offset_seconds > 59 or offset > _MAX_OFFSET_SECONDS:
            raise ValueError(f"Invalid instant: {text!r}")
        if match["sign"] == "-":
            offset = -offset
    try:
        local = datetime(
            int(match["year"]),
            int(match["month"]),
            int(match["day"]),
            hour,
            minute,
            second,
            nanos // 1000,
            tzinfo=timezone(timedelta(seconds=offset)),
        )
        if next_day:
            local += timedelta(days=1)
        return local.astimezone(UTC)
    except (ValueError, OverflowError) as error:
        raise ValueError(f"Invalid instant: {text!r}") from error


def format_instant(value: datetime) -> str:
    """``Instant.toString()``: UTC with a ``Z`` suffix, seconds always present, and the fraction
    printed in groups of three digits (``.500``, ``.123456``) and left out when zero.

    A naive ``value`` is taken as local time, as :meth:`datetime.astimezone` does.
    """
    utc = value.astimezone(UTC)
    text = (
        f"{utc.year:04d}-{utc.month:02d}-{utc.day:02d}"
        f"T{utc.hour:02d}:{utc.minute:02d}:{utc.second:02d}"
    )
    micros = utc.microsecond
    if micros:
        text += f".{micros // 1000:03d}" if micros % 1000 == 0 else f".{micros:06d}"
    return text + "Z"


def parse_local_date(text: str) -> date:
    """``LocalDate.parse`` (``DateTimeFormatter.ISO_LOCAL_DATE``): exactly ``YYYY-MM-DD`` with
    ASCII digits and a valid calendar date; no whitespace, basic form or week dates.

    :raises ValueError: for any other text, and for year 0 (which Java accepts but ``date``
        cannot hold)
    """
    if _LOCAL_DATE.fullmatch(text) is None:
        raise ValueError(f"Invalid date: {text!r}")
    try:
        return date.fromisoformat(text)
    except ValueError as error:
        raise ValueError(f"Invalid date: {text!r}") from error
