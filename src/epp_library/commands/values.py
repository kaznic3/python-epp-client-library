"""Value objects used inside commands: transfer ops, contact references, postal data, addresses."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import ClassVar

from epp_library import idn
from epp_library._compat import java_trim
from epp_library.commands import validation as v
from epp_library.commands.base import CommandExtension, masked_repr

__all__ = [
    "ContactReference",
    "Disclose",
    "DiscloseField",
    "DomainHostAttribute",
    "HostAddress",
    "PostalInfo",
    "ResidenceDetails",
    "TransferAction",
]


class TransferAction(Enum):
    """RFC 5730 transfer operation carried by the ``op`` attribute; the value is the wire form."""

    QUERY = "query"
    """Reads the state of a pending or completed transfer."""
    REQUEST = "request"
    """Asks to move the object to the requesting registrar; requires authorization data."""
    CANCEL = "cancel"
    """Withdraws a transfer requested by this registrar."""
    APPROVE = "approve"
    """Approves a transfer away from this registrar."""
    REJECT = "reject"
    """Rejects a transfer away from this registrar."""

    @property
    def wire(self) -> str:
        """Lower-case XML value of the ``op`` attribute."""
        wire: str = self.value
        return wire


@dataclass(frozen=True, slots=True)
class ContactReference:
    """RFC 5731 ``domain:contact`` association; ``type`` is ``admin``, ``billing`` or ``tech``."""

    TYPES: ClassVar[frozenset[str]] = frozenset({"admin", "billing", "tech"})

    type: str
    id: str

    def __post_init__(self) -> None:
        kind = v.required(self.type, "contact type").lower()
        if kind not in self.TYPES:
            raise ValueError("Contact type must be admin, billing or tech")
        object.__setattr__(self, "type", kind)
        object.__setattr__(self, "id", v.client_identifier(self.id, "contact id"))


@dataclass(frozen=True, slots=True)
class PostalInfo:
    """RFC 5733 ``contact:postalInfo`` used by ``contact:update`` and as the local form.

    ``None`` means "not supplied". When any address field is supplied, ``city`` and ``country``
    become required.
    """

    type: str
    name: str | None = None
    organization: str | None = None
    streets: Sequence[str] = ()
    city: str | None = None
    province: str | None = None
    postal_code: str | None = None
    country: str | None = None

    def __post_init__(self) -> None:
        kind = v.required(self.type, "postal type")
        if kind not in ("int", "loc"):
            raise ValueError("Postal type must be int or loc")
        object.__setattr__(self, "type", kind)
        if self.name is not None:
            object.__setattr__(self, "name", v.postal_line(self.name, "name"))
        if self.organization is not None:
            object.__setattr__(self, "organization", v.postal_line(self.organization, "org"))
        streets = tuple(v.postal_line(s, "street") for s in v.to_tuple(self.streets, "streets"))
        if len(streets) > 3:
            raise ValueError("At most three streets")
        object.__setattr__(self, "streets", streets)
        if (
            streets
            or self.city is not None
            or self.province is not None
            or self.postal_code is not None
            or self.country is not None
        ):
            object.__setattr__(self, "city", v.required(v.postal_line(self.city, "city"), "city"))
            if self.province is not None:
                object.__setattr__(self, "province", v.postal_line(self.province, "sp"))
            if self.postal_code is not None:
                object.__setattr__(self, "postal_code", v.postal_code(self.postal_code))
            object.__setattr__(self, "country", v.country(self.country, "country"))

    def has_address(self) -> bool:
        """Whether an address (city, country, optional streets) is present."""
        return self.city is not None


class DiscloseField(Enum):
    """One RFC 5733 disclose element; the value is ``(element, type)``."""

    NAME_INT = ("name", "int")
    NAME_LOC = ("name", "loc")
    ORG_INT = ("org", "int")
    ORG_LOC = ("org", "loc")
    ADDR_INT = ("addr", "int")
    ADDR_LOC = ("addr", "loc")
    VOICE = ("voice", None)
    FAX = ("fax", None)
    EMAIL = ("email", None)

    @property
    def element(self) -> str:
        """Local name of the disclose child element."""
        element: str = self.value[0]
        return element

    @property
    def type(self) -> str | None:
        """``int``/``loc`` for name, org and addr; ``None`` for voice, fax and email."""
        kind: str | None = self.value[1]
        return kind

    @classmethod
    def parse(cls, value: str) -> DiscloseField:
        """Parses ``name:loc``/``NAME_LOC``/``voice``; bare ``name``/``org``/``addr`` mean int."""
        normalized = java_trim(value).upper().replace(":", "_")
        if normalized in ("NAME", "ORG", "ADDR"):
            normalized += "_INT"
        try:
            return cls[normalized]
        except KeyError as error:
            raise ValueError(f"Unknown disclose field: {value}") from error


@dataclass(frozen=True, slots=True, init=False)
class Disclose:
    """RFC 5733 ``contact:disclose`` with flag ``0``/``1`` and at least one field."""

    Field: ClassVar[type[DiscloseField]] = DiscloseField

    flag: bool
    fields: frozenset[DiscloseField]

    def __init__(self, flag: bool, fields: Iterable[DiscloseField]) -> None:
        values = frozenset(v.to_tuple(fields, "fields"))
        if not values:
            raise ValueError("disclose requires at least one field")
        for item in values:
            if not isinstance(item, DiscloseField):
                raise TypeError("disclose fields must be Disclose.Field values")
        object.__setattr__(self, "flag", bool(flag))
        object.__setattr__(self, "fields", values)

    @property
    def ordered_fields(self) -> tuple[DiscloseField, ...]:
        """The fields in declaration order (the RFC 5733 schema order)."""
        return tuple(item for item in DiscloseField if item in self.fields)


@dataclass(frozen=True, slots=True, repr=False)
class ResidenceDetails(CommandExtension):
    """Registry contact residence details; ``country`` and ``external_id_type`` are upper-cased.

    ``repr`` masks ``external_id_value`` (the XML redactor masks ``externalIdValue`` as well).
    """

    country: str
    external_id_type: str
    external_id_value: str

    def __post_init__(self) -> None:
        country = v.required(self.country, "residence country").upper()
        if not re.fullmatch(r"[A-Z]{2}", country):
            raise ValueError("Residence country must be ISO-2")
        object.__setattr__(self, "country", country)
        object.__setattr__(
            self, "external_id_type", v.required(self.external_id_type, "externalIdType").upper()
        )
        object.__setattr__(
            self, "external_id_value", v.required(self.external_id_value, "externalIdValue")
        )

    def __repr__(self) -> str:
        return masked_repr(self, frozenset({"external_id_value"}))


_OCTET = "(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
_IPV4 = re.compile(_OCTET + r"(\." + _OCTET + "){3}")


@dataclass(frozen=True, slots=True)
class HostAddress:
    """RFC 5732 ``host:addr``: the literal (kept as written) and ``ip_version`` ``v4``/``v6``."""

    address: str
    ip_version: str

    def __post_init__(self) -> None:
        address = v.required(self.address, "host address")
        version = v.required(self.ip_version, "IP version")
        if version == "v4":
            if not _IPV4.fullmatch(address):
                raise ValueError(f"Invalid IPv4 address: {address}")
        elif version == "v6":
            if "%" in address or ":" not in address:
                raise ValueError(f"Invalid IPv6 address: {address}")
            try:
                ipaddress.IPv6Address(address)
            except ValueError as error:
                raise ValueError(f"Invalid IPv6 address: {address}") from error
        else:
            raise ValueError("IP version must be v4 or v6")
        object.__setattr__(self, "address", address)
        object.__setattr__(self, "ip_version", version)


@dataclass(frozen=True, slots=True)
class DomainHostAttribute:
    """RFC 5731 ``domain:hostAttr``: a normalised host name with optional glue addresses."""

    host_name: str
    addresses: Sequence[HostAddress] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "host_name", idn.normalize(self.host_name, "nameserver"))
        object.__setattr__(self, "addresses", v.to_tuple(self.addresses, "addresses"))
