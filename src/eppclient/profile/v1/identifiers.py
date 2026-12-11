"""Residence identifier rules of the registry contact extension (Java ``IdentifierFormats``).

* Schema limits for every country: ``externalIdType`` ``[A-Z]{1,20}``, ``externalIdValue``
  1..50 characters.
* Only Kazakhstan residents (``country=KZ``) are validated by the registry: BIN or IIN of exactly
  twelve digits; the control digit is not checked, as in the Java ``IdentifierFormats``.
* The top-10 reference guide lists formats of other countries for user interfaces only; the
  registry accepts free values, so :func:`advisory` reports a mismatch without rejecting it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from eppclient._compat import utf16_len
from eppclient.command.values import ResidenceDetails

__all__ = [
    "REFERENCES",
    "IdentifierFormats",
    "Reference",
    "advisory",
    "validate",
]


@dataclass(frozen=True, slots=True)
class Reference:
    """Reference format of one country (top-10 tax and civil identifiers guide).

    :param country: ISO 3166 alpha-2 country code
    :param types: ``externalIdType`` values the guide lists for the country
    :param pattern: expected format of ``externalIdValue`` (matched against the whole value)
    :param note: short Russian hint shown to the user when the value does not match
    """

    country: str
    types: tuple[str, ...]
    pattern: re.Pattern[str]
    note: str


def _reference(country: str, types: tuple[str, ...], regex: str, note: str) -> Reference:
    return Reference(country, types, re.compile(regex), note)


REFERENCES: tuple[Reference, ...] = (
    _reference("KZ", ("BIN", "IIN"), "[0-9]{12}", "Строго 12 цифр"),
    _reference("RU", ("INN",), "[0-9]{10}|[0-9]{12}", "10 (юр) или 12 (физ)"),
    _reference("US", ("EIN", "SSN"), "[0-9]{2}-[0-9]{7}|[0-9]{3}-[0-9]{2}-[0-9]{4}", "С дефисами"),
    _reference("CN", ("USCC",), "[0-9A-HJ-NP-RT-UW-Y]{18}", "18 знаков (без I, O, S, V, Z)"),
    _reference("DE", ("VAT",), "DE[0-9]{9}", "Префикс DE + 9 цифр"),
    _reference("UZ", ("STIR", "PINFL"), "[0-9]{9}|[0-9]{14}", "9 (юр) или 14 (физ)"),
    _reference("GB", ("CRN", "VAT"), "[0-9]{8}|GB[0-9]{9}", "8 цифр или GB + 9 цифр"),
    _reference("TR", ("VKN", "TCKN"), "[0-9]{10}|[0-9]{11}", "10 (юр) или 11 (физ)"),
    _reference("UA", ("EDRPOU",), "[0-9]{8}", "Строго 8 цифр для юрлиц"),
    _reference("AE", ("TRN",), "100[0-9]{12}", "100 + 12 цифр"),
)
"""Reference formats for ten common countries; used for advisory hints only."""

_TYPE = re.compile("[A-Z]{1,20}")
_KZ_VALUE = re.compile("[0-9]{12}")
_LINE_BREAKS = re.compile("[\t\r\n]")


def validate(residence: ResidenceDetails) -> None:
    """Registry rules; raises with a readable reason.

    :raises ValueError: if the type or value violates the schema, or a Kazakhstan resident does
        not use a 12-digit BIN or IIN
    """
    if not _TYPE.fullmatch(residence.external_id_type):
        raise ValueError("externalIdType must be 1..20 Latin capital letters, e.g. BIN or IIN")
    value = residence.external_id_value
    if utf16_len(value) > 50 or _LINE_BREAKS.search(value):
        raise ValueError("externalIdValue must be 1..50 characters without tabs or line breaks")
    if residence.country == "KZ":
        if residence.external_id_type not in ("BIN", "IIN"):
            raise ValueError("Kazakhstan residents use externalIdType BIN or IIN")
        if not _KZ_VALUE.fullmatch(value):
            raise ValueError("BIN/IIN of a Kazakhstan resident must be exactly 12 digits")


def advisory(residence: ResidenceDetails) -> str | None:
    """Warning text when a non-KZ identifier does not match the reference guide.

    :returns: Russian hint, or ``None`` for KZ, unknown countries and matching values
    """
    if residence.country == "KZ":
        return None
    for reference in REFERENCES:
        if reference.country != residence.country:
            continue
        if residence.external_id_type not in reference.types:
            return (
                f"Для страны {reference.country} в справочнике указаны типы "
                f"[{', '.join(reference.types)}]; реестр примет и другое значение"
            )
        if not reference.pattern.fullmatch(residence.external_id_value):
            return (
                f"Значение не соответствует справочному формату {reference.country} "
                f"({reference.note}); реестр проверяет формат только для KZ"
            )
    return None


class IdentifierFormats:
    """Namespace mirroring the Java ``IdentifierFormats`` utility class."""

    __slots__ = ()

    REFERENCES = REFERENCES
    validate = staticmethod(validate)
    advisory = staticmethod(advisory)
