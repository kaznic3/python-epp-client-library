"""Registry command extension values: kz-law-ext registration purpose and srvloc server location.

Value types only; the registry codec writes them as XML.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from epp_library._compat import is_blank, java_trim, utf16_len
from epp_library.commands.base import CommandExtension

__all__ = ["RegistrationPurpose", "ServerLocation"]

_WHITESPACE_RUN = re.compile(r"[ \t\n\x0b\f\r]+")


def _squeeze(value: str) -> str:
    r"""Java ``trim().replaceAll("\\s+", " ")`` (``\s`` is ASCII whitespace in Java)."""
    return _WHITESPACE_RUN.sub(" ", java_trim(value))


@dataclass(frozen=True, slots=True)
class RegistrationPurpose(CommandExtension):
    """kz-law-ext ``registration-purpose`` for ``domain:create`` and ``domain:update``.

    The intended use of the domain required by the Rules of registration of domain names in the
    Kazakhstan segment.

    :param text: purpose in free text; trimmed, inner whitespace collapsed to single spaces
    :raises ValueError: if the text is ``None`` or blank
    """

    text: str

    def __post_init__(self) -> None:
        if self.text is None or is_blank(self.text):
            raise ValueError("registration-purpose must not be blank")
        object.__setattr__(self, "text", _squeeze(self.text))


@dataclass(frozen=True, slots=True)
class ServerLocation(CommandExtension):
    """srvloc-1.0: where the server equipment of the domain's Internet resource is placed.

    Used on ``domain:create`` and ``domain:update`` and returned by ``domain:info``.

    :param street: street address, at most 255 characters
    :param city: city, at most 255 characters
    :param province: state or province (``srvloc:sp``), at most 255 characters
    :raises ValueError: if a line is blank or longer than 255 characters
    """

    street: str
    city: str
    province: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "street", _line(self.street, "srvloc:street"))
        object.__setattr__(self, "city", _line(self.city, "srvloc:city"))
        object.__setattr__(self, "province", _line(self.province, "srvloc:sp"))


def _line(value: str | None, name: str) -> str:
    if value is None or is_blank(value):
        raise ValueError(f"{name} is required")
    result = _squeeze(value)
    if utf16_len(result) > 255:
        raise ValueError(f"{name} must be at most 255 characters")
    return result
