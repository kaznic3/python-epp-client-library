"""Host and domain name syntax shared by every command (Java ``DomainNames``).

* RFC 1034 3.5, RFC 1035 2.3.4, RFC 1123 2.1, RFC 2181 11: LDH labels of 1..63 octets, the whole
  name at most 253 characters in text form, no empty labels, no trailing root dot.
* RFC 3490 (IDNA2003), RFC 3491 (Nameprep), RFC 3492 (Punycode): a Unicode name such as
  ``пример.қаз`` is converted to its A-label form ``xn--e1afmkfd.xn--80ao21a``. The conversion
  reproduces ``java.net.IDN.toASCII(name, USE_STD3_ASCII_RULES)`` on top of the standard library's
  IDNA2003 building blocks (``encodings.idna.nameprep`` and the ``punycode`` codec).
* The top-level label cannot be all-numeric (RFC 1123 2.1), so a name is never confused with an
  IPv4 literal.

EPP always carries the lower-case A-label; :func:`to_unicode` is for display only.
"""

from __future__ import annotations

import re
from encodings import idna as _idna

from epp_library._compat import is_blank, java_trim

__all__ = [
    "MAX_LABEL_LENGTH",
    "MAX_NAME_LENGTH",
    "DomainNames",
    "is_within",
    "normalize",
    "to_unicode",
]

MAX_NAME_LENGTH = 253
"""Maximum ASCII textual name length, excluding the root dot."""

MAX_LABEL_LENGTH = 63
"""Maximum ASCII label length in octets."""

_ACE_PREFIX = "xn--"
# RFC 3490 3.1: full stop, ideographic full stop, fullwidth full stop, halfwidth ideographic stop.
_DOTS = re.compile("[.。．｡]")
_LDH_LABEL = re.compile(r"[a-z0-9-]+")
_DIGITS = re.compile(r"[0-9]+")


def _is_non_ldh_ascii(char: str) -> bool:
    code = ord(char)
    return code <= 0x7F and not (char.isascii() and (char.isalnum() or char == "-"))


def _label_to_ascii(label: str) -> str:
    """``IDN.toASCII`` of one label with ``USE_STD3_ASCII_RULES`` and without ALLOW_UNASSIGNED."""
    ascii_input = label.isascii()
    if ascii_input:
        prepared = label
    else:
        try:
            prepared = _idna.nameprep(label)
        except UnicodeError as error:
            raise ValueError(str(error)) from error
    if not prepared:
        raise ValueError("Empty label is not a legal name")
    if any(_is_non_ldh_ascii(char) for char in prepared):
        raise ValueError("Contains non-LDH ASCII characters")
    if prepared.startswith("-") or prepared.endswith("-"):
        raise ValueError("Has leading or trailing hyphen")
    result = prepared
    if not ascii_input and not prepared.isascii():
        if prepared[:4].lower() == _ACE_PREFIX:
            raise ValueError("The input starts with the ACE Prefix")
        result = _ACE_PREFIX + prepared.encode("punycode").decode("ascii")
    if len(result) > MAX_LABEL_LENGTH:
        raise ValueError("The label in the input is too long")
    return result


def _label_to_unicode(label: str) -> str:
    """``IDN.toUnicode`` of one label: never fails, returns the input when it cannot decode."""
    if label.isascii():
        prepared = label
    else:
        try:
            prepared = _idna.nameprep(label)
        except UnicodeError:
            return label
    if prepared[:4].lower() != _ACE_PREFIX:
        return label
    try:
        decoded = prepared[4:].encode("ascii").decode("punycode")
        again = _label_to_ascii(decoded)
    except (UnicodeError, ValueError):
        return label
    if again.lower() == prepared.lower():
        return decoded
    return label


def _split(name: str) -> tuple[list[str], bool]:
    """Splits on IDNA dots; returns the labels and whether a trailing dot was present."""
    labels = _DOTS.split(name)
    if len(labels) > 1 and labels[-1] == "":
        return labels[:-1], True
    return labels, False


def _to_ascii(name: str) -> str:
    if _DOTS.fullmatch(name):
        return "."
    labels, trailing = _split(name)
    ascii_name = ".".join(_label_to_ascii(label) for label in labels)
    return ascii_name + "." if trailing else ascii_name


def normalize(value: str | None, field: str = "domain name") -> str:
    """Converts a domain or host name to lower-case ASCII and validates its labels and length.

    :param value: Unicode or ASCII name; surrounding whitespace (Java ``trim``) is removed
    :param field: field description used in validation errors
    :returns: normalised A-label name with at least two labels and no root dot
    :raises ValueError: if the value is absent or violates the documented name rules
    """
    if value is None or is_blank(value):
        raise ValueError(f"{field} is required")
    trimmed = java_trim(value)
    try:
        ascii_name = _to_ascii(trimmed).lower()
    except ValueError as error:
        raise ValueError(f"Invalid {field} {trimmed}: {error}") from error
    if ascii_name.endswith("."):
        raise ValueError(f"Invalid {field} {trimmed}: trailing dot is not allowed in EPP")
    if len(ascii_name) > MAX_NAME_LENGTH:
        raise ValueError(f"Invalid {field} {trimmed}: longer than 253 characters")
    labels = ascii_name.split(".")
    if len(labels) < 2:
        raise ValueError(f"Invalid {field} {trimmed}: at least two labels are required")
    for label in labels:
        _check_label(label, field, trimmed)
    if _DIGITS.fullmatch(labels[-1]):
        raise ValueError(f"Invalid {field} {trimmed}: top-level label cannot be numeric")
    return ascii_name


def _check_label(label: str, field: str, original: str) -> None:
    if not label or len(label) > MAX_LABEL_LENGTH:
        raise ValueError(f"Invalid {field} {original}: label length must be 1..63")
    if not _LDH_LABEL.fullmatch(label) or label.startswith("-") or label.endswith("-"):
        raise ValueError(f"Invalid {field} {original}: label {label} is not LDH")
    if label.startswith(_ACE_PREFIX) and _label_to_unicode(label) == label:
        raise ValueError(f"Invalid {field} {original}: malformed A-label {label}")


def to_unicode(ascii_name: str | None) -> str:
    """Converts an A-label name for display without validating it as an EPP command input.

    :returns: Unicode presentation (undecodable labels unchanged), or ``""`` for ``None``
    """
    if ascii_name is None:
        return ""
    if is_blank(ascii_name):
        return ascii_name
    if _DOTS.fullmatch(ascii_name):
        return "."
    labels, trailing = _split(ascii_name)
    result = ".".join(_label_to_unicode(label) for label in labels)
    return result + "." if trailing else result


def is_within(name: str, zone: str) -> bool:
    """Tests zone membership at a label boundary without performing normalisation.

    :returns: ``True`` for the zone itself or a name ending with a dot followed by the zone
    """
    return name == zone or name.endswith("." + zone)


class DomainNames:
    """Namespace mirroring the Java ``DomainNames`` utility class."""

    __slots__ = ()

    MAX_NAME_LENGTH = MAX_NAME_LENGTH
    MAX_LABEL_LENGTH = MAX_LABEL_LENGTH

    normalize = staticmethod(normalize)
    to_unicode = staticmethod(to_unicode)
    is_within = staticmethod(is_within)
