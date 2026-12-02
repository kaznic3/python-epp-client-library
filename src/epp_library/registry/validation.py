"""Registry rules of the documentation release 01.06.2026 (Java ``RegistryValidation``).

These go beyond the RFC syntax:

* Appendix 1: every contact text field outside ``postalInfo type="loc"`` is Latin
  (transliterated); residence details follow :mod:`epp_library.registry.identifiers`.
* The address of ``contact:create`` and of a ``postalInfo type="int"`` in ``contact:update`` has a
  state or province (``sp``) and a postal code (``pc``) for every country; the registry answers
  2003 without naming the element otherwise.
* The registry serves the .KZ and .ҚАЗ (``xn--80ao21a``) zones.
* A domain is created with a registrant and, when delegated, with at least two distinct
  nameservers.
"""

from __future__ import annotations

from typing import Any

from epp_library import idn
from epp_library._compat import is_blank
from epp_library.commands.base import EppCommand
from epp_library.commands.contact import ContactCreate, ContactUpdate
from epp_library.commands.domain import (
    DomainCheck,
    DomainCreate,
    DomainDelete,
    DomainInfo,
    DomainRenew,
    DomainTransfer,
    DomainUpdate,
)
from epp_library.registry import delegation, identifiers, transliterate

__all__ = ["ZONES", "RegistryValidation", "validate", "zone"]

ZONES: tuple[str, ...] = ("kz", "xn--80ao21a")
"""Zones served by the registry in ASCII form: .kz and .қаз."""


def validate(command: EppCommand[Any]) -> None:
    """Applies the registry rules to a command before it is encoded.

    Commands without registry rules pass unchanged.

    :raises ValueError: if a domain is outside the registry zones, a domain is created without a
        registrant or with exactly one distinct nameserver, contact text or residence details
        break appendix 1, or a contact address lacks sp or pc
    """
    if isinstance(command, ContactCreate):
        _contact_create(command)
    elif isinstance(command, ContactUpdate):
        _contact_update(command)
    elif isinstance(command, DomainCreate):
        zone(command.name)
        delegation.validate(delegation.names(command.nameservers, command.host_attributes))
        if not command.registrant:
            raise ValueError("The registry requires a registrant for domain:create")
    elif isinstance(command, DomainCheck):
        for name in command.names:
            zone(name)
    elif isinstance(
        command, DomainUpdate | DomainInfo | DomainDelete | DomainRenew | DomainTransfer
    ):
        zone(command.name)


def zone(ascii_name: str) -> None:
    """Rejects names outside the registry zones.

    :param ascii_name: normalised ASCII domain name
    :raises ValueError: if the name is not below .kz or .қаз
    """
    if not any(idn.is_within(ascii_name, item) for item in ZONES):
        raise ValueError(
            f"Domain {idn.to_unicode(ascii_name)} is outside the registry zones .kz and .қаз"
        )


def _contact_create(create: ContactCreate) -> None:
    _latin("name", create.name)
    _latin("org", create.organization)
    for street in create.streets:
        _latin("street", street)
    _latin("city", create.city)
    _latin("sp", create.province)
    _latin("pc", create.postal_code)
    _latin("email", create.email)
    if create.residence_details is not None:
        identifiers.validate(create.residence_details)
    _address_codes(create.province, create.postal_code)


def _contact_update(update: ContactUpdate) -> None:
    for postal in update.postal_info:
        if postal.type != "int":
            continue
        _latin("name", postal.name)
        _latin("org", postal.organization)
        for street in postal.streets:
            _latin("street", street)
        _latin("city", postal.city)
        _latin("sp", postal.province)
        _latin("pc", postal.postal_code)
    _latin("email", update.email)
    residence = update.residence_details()
    if residence is not None:
        identifiers.validate(residence)
    for postal in update.postal_info:
        if postal.type == "int" and postal.has_address():
            _address_codes(postal.province, postal.postal_code)


def _address_codes(province: str | None, postal_code: str | None) -> None:
    if is_blank(province) or is_blank(postal_code):
        raise ValueError(
            "The registry requires sp (state or province) and pc (postal code) in a contact address"
        )


def _latin(field: str, value: str | None) -> None:
    if not value or transliterate.is_latin(value):
        return
    raise ValueError(
        f"Field {field} must be written in Latin letters (registry appendix 1); suggested: "
        f"{transliterate.transliterate(value)}"
    )


class RegistryValidation:
    """Namespace mirroring the Java ``RegistryValidation`` utility class."""

    __slots__ = ()

    ZONES = ZONES
    validate = staticmethod(validate)
    zone = staticmethod(zone)
