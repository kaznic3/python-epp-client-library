"""Minimal RFC 8259 JSON reading for RDAP responses.

Objects become ``dict`` in document order, arrays ``list``, every number a :class:`decimal.Decimal`
plus ``str``, ``bool`` and ``None``. Nesting depth is limited to protect against hostile input.
Parsing is done by :func:`json.loads`; non-RFC number forms such as ``01``, ``1.`` and ``-.5``
are rejected, and error messages carry Python's offsets.
"""

from __future__ import annotations

import json
import re
from decimal import Decimal
from typing import Any

__all__ = ["MAX_DEPTH", "Json"]

MAX_DEPTH = 256
"""Deepest allowed value: the top-level value has depth 0, children of a container one more."""

# Strings (skipped as a unit, unrolled to avoid backtracking) and structural brackets.
_TOKENS = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"|[\[\]{}]', re.DOTALL)
_EMPTY_CLOSE = re.compile(r"[ \t\r\n]*[\]}]")


def _check_depth(text: str) -> None:
    """Rejects any value deeper than :data:`MAX_DEPTH`, before the recursive decoder runs.

    A container opened while ``MAX_DEPTH + 1`` containers are already open, or any content inside
    a container at depth ``MAX_DEPTH``, would be a value at depth ``MAX_DEPTH + 1``.
    """
    level = 0
    for match in _TOKENS.finditer(text):
        token = match.group()
        if token in "[{":
            if level > MAX_DEPTH:
                raise ValueError(f"JSON nesting is too deep at offset {match.start()}")
            level += 1
            if level > MAX_DEPTH and not _EMPTY_CLOSE.match(text, match.end()):
                raise ValueError(f"JSON nesting is too deep at offset {match.end()}")
        elif token in "]}":
            level = max(level - 1, 0)


def _number(text: str) -> Decimal:
    value = Decimal(text)
    # BigDecimal has no negative zero: "-0" and "-0.0" print as "0" and "0.0".
    return value.copy_abs() if value.is_zero() else value


def _constant(name: str) -> Any:
    raise ValueError(f"Unexpected literal {name}")


def _java_text(value: Any) -> str:
    """``Object.toString()`` of a parsed value (nested elements print ``null`` for null)."""
    if value is None:
        return "null"
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list):
        return "[" + ", ".join(_java_text(item) for item in value) + "]"
    if isinstance(value, dict):
        return "{" + ", ".join(f"{key}={_java_text(item)}" for key, item in value.items()) + "}"
    return str(value)


class Json:
    """Namespace mirroring the Java ``Json`` utility class."""

    __slots__ = ()

    @staticmethod
    def parse(text: str) -> Any:
        """Parses one JSON value that spans the whole text.

        :returns: ``dict``, ``list``, ``Decimal``, ``str``, ``bool``, or ``None`` for ``null``
        :raises ValueError: if the text is not valid JSON or nests too deeply
        """
        if not isinstance(text, str):
            raise TypeError("JSON text must be a str")
        _check_depth(text)
        try:
            return json.loads(
                text,
                parse_float=_number,
                parse_int=_number,
                parse_constant=_constant,
                object_pairs_hook=dict,
            )
        except RecursionError as error:  # pragma: no cover - prevented by _check_depth
            raise ValueError("JSON nesting is too deep") from error

    @staticmethod
    def object(value: Any) -> dict[str, Any]:
        """Views a parsed value as an object: the dict itself, or an empty dict otherwise."""
        return value if isinstance(value, dict) else {}

    @staticmethod
    def array(value: Any) -> list[Any]:
        """Views a parsed value as an array: the list itself, or an empty list otherwise."""
        return value if isinstance(value, list) else []

    @staticmethod
    def string(value: Any) -> str:
        """Text of a parsed value: the string itself, its Java ``toString()`` form, or ``""``."""
        if value is None:
            return ""
        return _java_text(value)
