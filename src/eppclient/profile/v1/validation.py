"""Registry rules of the documentation release 01.06.2026 (Java ``Validation``).

These go beyond the RFC syntax:

* Appendix 1: every contact text field outside ``postalInfo type="loc"`` is Latin
  (transliterated); residence details follow :mod:`eppclient.profile.v1.identifiers`.
* The registry serves the .KZ and .ҚАЗ (``xn--80ao21a``) zones.
* A domain is created with a registrant and, when delegated, with at least two distinct
  nameservers.
"""

from __future__ import annotations

from typing import Any

from eppclient import idn
from eppclient.command.base import EppCommand
from eppclient.command.contact import ContactCreate, ContactUpdate
from eppclient.command.domain import (
    DomainCheck,
    DomainCreate,
    DomainDelete,
    DomainInfo,
    DomainRenew,
    DomainTransfer,
    DomainUpdate,
)
from eppclient.profile.v1 import delegation, identifiers, transliterate

__all__ = ["ZONES", "Validation", "validate", "zone"]

ZONES: tuple[str, ...] = ("kz", "xn--80ao21a")
"""Zones served by the registry in ASCII form: .kz and .қаз."""


def validate(command: EppCommand[Any]) -> None:
    """Applies the registry rules to a command before it is encoded.

    Commands without registry rules pass unchanged.

    :raises ValueError: if a domain is outside the registry zones, a domain is created without a
        registrant or with exactly one distinct nameserver, contact text or residence details
        break appendix 1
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


def _latin(field: str, value: str | None) -> None:
    if not value or transliterate.is_latin(value):
        return
    raise ValueError(
        f"Field {field} must be written in Latin letters (registry appendix 1); suggested: "
        f"{transliterate.transliterate(value)}"
    )


class Validation:
    """Namespace mirroring the Java ``Validation`` utility class."""

    __slots__ = ()

    ZONES = ZONES
    validate = staticmethod(validate)
    zone = staticmethod(zone)
