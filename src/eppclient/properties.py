"""Reader and writer for the ``java.util.Properties`` text format (UTF-8 files).

Reading follows ``Properties.load(Reader)`` exactly: natural lines end at ``\\n``, ``\\r`` or
``\\r\\n``; leading blanks (space, tab, form feed) are skipped; ``#`` and ``!`` start comment
lines; an odd number of trailing backslashes continues the line; the key ends at the first
unescaped ``=``, ``:`` or blank; escapes ``\\t \\n \\r \\f \\uXXXX`` are decoded and any other
escaped character stands for itself. Writing follows ``Properties.store(Writer, ...)`` and replaces
the file atomically (temporary file + ``os.replace``).
"""

from __future__ import annotations

import os
import tempfile
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime
from pathlib import Path

__all__ = [
    "format_properties",
    "parse_properties",
    "read_properties",
    "write_properties",
]

_BLANKS = " \t\f"
_HEX = "0123456789abcdefABCDEF"


def _logical_lines(text: str) -> Iterator[str]:
    """Java ``Properties.LineReader.readLine`` over an in-memory string."""
    size = len(text)
    position = 0
    skip_lf = False
    while True:
        line: list[str] = []
        skip_white_space = True
        appended_line_begin = False
        preceding_backslash = False
        while True:
            if position >= size:
                if not line:
                    return
                yield "".join(line[:-1] if preceding_backslash else line)
                return
            char = text[position]
            position += 1
            if skip_lf:
                skip_lf = False
                if char == "\n":
                    continue
            if skip_white_space:
                if char in _BLANKS:
                    continue
                if not appended_line_begin and char in "\r\n":
                    continue
                skip_white_space = False
                appended_line_begin = False
            if not line and char in "#!":
                # Comment: consume the rest of the natural line.
                while position < size:
                    char = text[position]
                    position += 1
                    if char == "\n":
                        break
                    if char == "\r":
                        skip_lf = True
                        break
                skip_white_space = True
                continue
            if char not in "\r\n":
                line.append(char)
                preceding_backslash = (not preceding_backslash) if char == "\\" else False
                continue
            # End of a natural line.
            if not line:
                skip_white_space = True
                continue
            if position >= size:
                yield "".join(line[:-1] if preceding_backslash else line)
                return
            if preceding_backslash:
                line.pop()
                skip_white_space = True
                appended_line_begin = True
                preceding_backslash = False
                if char == "\r":
                    skip_lf = True
                continue
            if char == "\r":
                skip_lf = True
            yield "".join(line)
            break


def _unescape(text: str) -> str:
    """Java ``Properties.loadConvert``."""
    out: list[str] = []
    index = 0
    size = len(text)
    while index < size:
        char = text[index]
        index += 1
        if char != "\\":
            out.append(char)
            continue
        if index >= size:
            break
        char = text[index]
        index += 1
        if char == "u":
            digits = text[index : index + 4]
            if len(digits) < 4 or any(digit not in _HEX for digit in digits):
                raise ValueError("Malformed \\uxxxx encoding.")
            out.append(chr(int(digits, 16)))
            index += 4
        else:
            out.append({"t": "\t", "r": "\r", "n": "\n", "f": "\f"}.get(char, char))
    return "".join(out)


def parse_properties(text: str) -> dict[str, str]:
    """Parses properties text; later duplicates win. A leading UTF-8 BOM is ignored.

    Raises ``ValueError`` for a malformed ``\\uXXXX`` escape.
    """
    if text.startswith("﻿"):
        text = text[1:]
    values: dict[str, str] = {}
    for line in _logical_lines(text):
        limit = len(line)
        key_length = 0
        value_start = limit
        has_separator = False
        preceding_backslash = False
        while key_length < limit:
            char = line[key_length]
            if char in "=:" and not preceding_backslash:
                value_start = key_length + 1
                has_separator = True
                break
            if char in _BLANKS and not preceding_backslash:
                value_start = key_length + 1
                break
            preceding_backslash = (not preceding_backslash) if char == "\\" else False
            key_length += 1
        while value_start < limit:
            char = line[value_start]
            if char not in _BLANKS:
                if not has_separator and char in "=:":
                    has_separator = True
                else:
                    break
            value_start += 1
        values[_unescape(line[:key_length])] = _unescape(line[value_start:])
    return values


def read_properties(path: str | os.PathLike[str]) -> dict[str, str]:
    """Reads a UTF-8 properties file (``UnicodeDecodeError`` for invalid UTF-8)."""
    with open(path, encoding="utf-8", newline="") as stream:
        return parse_properties(stream.read())


def _escape(text: str, *, escape_space: bool) -> str:
    """Java ``Properties.saveConvert`` for a ``Writer`` (non-ASCII is written as is)."""
    out: list[str] = []
    for index, char in enumerate(text):
        code = ord(char)
        if 61 < code < 127:
            out.append("\\\\" if char == "\\" else char)
        elif char == " ":
            out.append("\\ " if index == 0 or escape_space else " ")
        elif char == "\t":
            out.append("\\t")
        elif char == "\n":
            out.append("\\n")
        elif char == "\r":
            out.append("\\r")
        elif char == "\f":
            out.append("\\f")
        elif char in "=:#!":
            out.append("\\" + char)
        else:
            out.append(char)
    return "".join(out)


def _comment_lines(comment: str) -> list[str]:
    lines = comment.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    return [line if line[:1] in ("#", "!") else "#" + line for line in lines]


def format_properties(
    values: Mapping[str, str], comment: str | None = None, *, timestamp: bool = True
) -> str:
    """Renders properties like ``Properties.store``: optional comment, date comment, entries."""
    lines: list[str] = []
    if comment is not None:
        lines.extend(_comment_lines(comment))
    if timestamp:
        lines.append("#" + datetime.now(UTC).strftime("%a %b %d %H:%M:%S UTC %Y"))
    for key, value in values.items():
        lines.append(f"{_escape(key, escape_space=True)}={_escape(value, escape_space=False)}")
    return "".join(line + "\n" for line in lines)


def write_properties(
    path: str | os.PathLike[str],
    values: Mapping[str, str],
    comment: str | None = "EPP Client local settings",
) -> None:
    """Saves UTF-8 properties through a temporary file in the same directory and ``os.replace``.

    Parent directories are created. The temporary file is removed on failure.
    """
    target = Path(path).absolute()
    target.parent.mkdir(parents=True, exist_ok=True)
    text = format_properties(values, comment)
    descriptor, temporary = tempfile.mkstemp(prefix=".settings-", suffix=".tmp", dir=target.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
    finally:
        if os.path.exists(temporary):
            os.remove(temporary)
