r"""Field rules shared by the commands (Java ``CommandValidation``).

Java ``trim()``/``String.length()`` semantics are kept through :mod:`epp_library._compat`. Java's
``\s``/``\S`` regex classes are ASCII-only, so they are spelled out explicitly here.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import TypeVar

from epp_library._compat import is_blank, java_trim, utf16_len
from epp_library.commands.base import CommandExtension

__all__ = [
    "client_identifier",
    "country",
    "email",
    "extensions",
    "identifiers",
    "non_empty",
    "optional",
    "phone",
    "postal_code",
    "postal_line",
    "required",
    "to_tuple",
]

T = TypeVar("T")

_JAVA_SPACE = " \t\n\x0b\f\r"
_TOKEN = re.compile(f"[^{_JAVA_SPACE}]+")
_PHONE = re.compile(r"\+[0-9]{1,3}\.[0-9]{1,14}")
_EMAIL = re.compile(rf"[^@{_JAVA_SPACE}]+@[^@{_JAVA_SPACE}]+\.[^@{_JAVA_SPACE}]+")
_COUNTRY = re.compile(r"[A-Z]{2}")
JAVA_WHITESPACE = re.compile(f"[{_JAVA_SPACE}]")
r"""Java regex ``\s``: the ASCII whitespace characters only."""


def required(value: str | None, name: str) -> str:
    """Rejects ``None`` and blank values; returns the Java-trimmed value."""
    if value is None or is_blank(value):
        raise ValueError(f"{name} is required")
    return java_trim(value)


def optional(value: str | None) -> str:
    """``None`` becomes ``""``; anything else is Java-trimmed."""
    return "" if value is None else java_trim(value)


def to_tuple(values: Iterable[T] | None, name: str = "values") -> tuple[T, ...]:
    """Immutable copy of a sequence (Java ``List.copyOf``); ``None`` becomes ``()``.

    :raises TypeError: if a bare string is passed instead of a sequence, or an element is ``None``
    """
    if values is None:
        return ()
    if isinstance(values, str | bytes):
        raise TypeError(f"{name} must be a sequence, not a string")
    result = tuple(values)
    if any(item is None for item in result):
        raise TypeError(f"{name} must not contain None")
    return result


def non_empty(values: Iterable[T] | None, name: str) -> tuple[T, ...]:
    """Immutable copy that must contain at least one element."""
    result = to_tuple(values, name)
    if not result:
        raise ValueError(f"{name} is required")
    return result


def identifiers(values: Iterable[str] | None, name: str) -> tuple[str, ...]:
    """Non-empty list of required, trimmed strings."""
    return tuple(required(value, name) for value in non_empty(values, name))


def client_identifier(value: str | None, name: str) -> str:
    """RFC 5730 ``eppcom:clIDType`` (contact identifiers): a token of 3..16 characters."""
    result = required(value, name)
    if not 3 <= utf16_len(result) <= 16 or not _TOKEN.fullmatch(result):
        raise ValueError(f"{name} must be 3..16 characters without spaces (RFC 5730 clIDType)")
    return result


def postal_line(value: str | None, name: str) -> str:
    """RFC 5733 ``contact:postalLineType``: at most 255 characters; blank means not provided."""
    result = optional(value)
    if utf16_len(result) > 255:
        raise ValueError(f"{name} must be at most 255 characters")
    return result


def postal_code(value: str | None) -> str:
    """RFC 5733 ``contact:pcType``: at most 16 characters."""
    result = optional(value)
    if utf16_len(result) > 16:
        raise ValueError("postalCode must be at most 16 characters")
    return result


def phone(value: str | None, name: str) -> str:
    """RFC 5733 ``contact:e164StringType`` ``+CC.NUMBER``, at most 17 characters; may be empty."""
    result = optional(value)
    if result and (utf16_len(result) > 17 or not _PHONE.fullmatch(result)):
        raise ValueError(f"{name} must have E.164 form +CC.NUMBER and at most 17 characters")
    return result


def email(value: str | None) -> str:
    """Required e-mail with a basic addr-spec shape; the registry performs the real check."""
    result = required(value, "email")
    if not _EMAIL.fullmatch(result):
        raise ValueError(f"email has an invalid format: {result}")
    return result


def country(value: str | None, name: str) -> str:
    """Required ISO 3166 alpha-2 code, upper-cased."""
    result = required(value, name).upper()
    if not _COUNTRY.fullmatch(result):
        raise ValueError(f"{name} must be an ISO 3166 alpha-2 code")
    return result


def extensions(values: Iterable[CommandExtension] | None) -> tuple[CommandExtension, ...]:
    """Immutable copy of command extensions; every element must be a :class:`CommandExtension`."""
    result = to_tuple(values, "extensions")
    for value in result:
        if not isinstance(value, CommandExtension):
            raise TypeError(f"extension must be a CommandExtension, got {type(value).__name__}")
    return result
