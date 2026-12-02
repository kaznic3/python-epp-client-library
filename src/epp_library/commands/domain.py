"""RFC 5731 domain commands."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import KW_ONLY, dataclass
from datetime import date, datetime
from enum import Enum
from typing import Any, ClassVar

from epp_library import idn
from epp_library._compat import is_blank
from epp_library.commands import validation as v
from epp_library.commands.base import CommandExtension, EppCommand, masked_repr
from epp_library.commands.statuses import StatusCodes
from epp_library.commands.values import ContactReference, DomainHostAttribute, TransferAction
from epp_library.responses import (
    CheckResult,
    CreatedResult,
    DomainInfoResult,
    DomainRenewResult,
    EmptyResult,
    TransferResult,
)

__all__ = [
    "DomainCheck",
    "DomainCreate",
    "DomainDelete",
    "DomainInfo",
    "DomainInfoHosts",
    "DomainRenew",
    "DomainTransfer",
    "DomainUpdate",
]

_AUTH = frozenset({"auth_info"})


def _period(value: int | None, message: str) -> None:
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("period must be an int")
    if not 1 <= value <= 99:
        raise ValueError(message)


def _names(values: Sequence[str] | None, name: str, field: str) -> tuple[str, ...]:
    return tuple(idn.normalize(value, field) for value in v.to_tuple(values, name))


def _registrant(value: str | None) -> str:
    registrant = v.optional(value)
    return v.client_identifier(registrant, "registrant") if registrant else ""


@dataclass(frozen=True, slots=True)
class DomainCheck(EppCommand[CheckResult]):
    """Checks whether domain names are available; names are normalised to A-labels."""

    operation: ClassVar[str] = "domain:check"
    mutating: ClassVar[bool] = False

    names: Sequence[str]

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "names",
            tuple(
                idn.normalize(value, "domain name")
                for value in v.identifiers(self.names, "domain names")
            ),
        )


class DomainInfoHosts(Enum):
    """``hosts`` attribute of ``domain:name`` in ``domain:info``; the value is the wire form."""

    ALL = "all"
    DEL = "del"
    SUB = "sub"
    NONE = "none"

    @property
    def wire_value(self) -> str:
        """Lower-case XML attribute value."""
        wire: str = self.value
        return wire


@dataclass(frozen=True, slots=True, repr=False)
class DomainInfo(EppCommand[DomainInfoResult]):
    """Queries domain information. ``hosts`` defaults to ``ALL``; ``auth_info`` is kept as given."""

    Hosts: ClassVar[type[DomainInfoHosts]] = DomainInfoHosts

    operation: ClassVar[str] = "domain:info"
    mutating: ClassVar[bool] = False

    name: str
    hosts: DomainInfoHosts = DomainInfoHosts.ALL
    auth_info: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", idn.normalize(self.name, "domain name"))
        if self.hosts is None:
            object.__setattr__(self, "hosts", DomainInfoHosts.ALL)
        elif not isinstance(self.hosts, DomainInfoHosts):
            raise TypeError("hosts must be DomainInfo.Hosts")
        object.__setattr__(self, "auth_info", "" if self.auth_info is None else self.auth_info)

    def __repr__(self) -> str:
        return masked_repr(self, _AUTH)


@dataclass(frozen=True, slots=True, repr=False)
class DomainCreate(EppCommand[CreatedResult]):
    """Creates a domain.

    ``years`` is the period value (``None`` = registry default) in ``period_unit`` ``"y"``
    (default) or ``"m"`` (see :meth:`months`), 1..99. Nameservers are either host objects
    (``nameservers``, normalised, no duplicates) or ``host_attributes``, never both.
    ``registrant`` is optional; ``auth_info`` is required and trimmed.
    """

    operation: ClassVar[str] = "domain:create"
    mutating: ClassVar[bool] = True

    name: str
    _: KW_ONLY
    years: int | None = None
    nameservers: Sequence[str] = ()
    registrant: str = ""
    contacts: Sequence[ContactReference] = ()
    auth_info: str = ""
    period_unit: str = "y"
    host_attributes: Sequence[DomainHostAttribute] = ()
    extensions: Sequence[CommandExtension] = ()

    def __post_init__(self) -> None:
        set_ = object.__setattr__
        set_(self, "name", idn.normalize(self.name, "domain name"))
        unit = (
            "y"
            if self.period_unit is None or is_blank(self.period_unit)
            else v.optional(self.period_unit)
        )
        if unit not in ("y", "m"):
            raise ValueError("period unit must be y or m")
        set_(self, "period_unit", unit)
        _period(self.years, "period must be 1..99 (RFC 5731 pLimitType)")
        nameservers = tuple(
            idn.normalize(v.required(value, "nameserver"), "nameserver")
            for value in v.to_tuple(self.nameservers, "nameservers")
        )
        if len(set(nameservers)) != len(nameservers):
            raise ValueError("Duplicate nameserver")
        set_(self, "nameservers", nameservers)
        host_attributes = v.to_tuple(self.host_attributes, "host_attributes")
        if nameservers and host_attributes:
            raise ValueError("domain:ns uses hostObj or hostAttr, not both")
        if len({item.host_name for item in host_attributes}) != len(host_attributes):
            raise ValueError("Duplicate hostAttr nameserver")
        set_(self, "host_attributes", host_attributes)
        set_(self, "contacts", v.to_tuple(self.contacts, "contacts"))
        set_(self, "registrant", _registrant(self.registrant))
        set_(self, "auth_info", v.required(self.auth_info, "authInfo"))
        set_(self, "extensions", v.extensions(self.extensions))

    @classmethod
    def months(cls, name: str, months: int, **fields: Any) -> DomainCreate:
        """Creates the command with a period in months (Java ``Builder.months``)."""
        return cls(name, years=months, period_unit="m", **fields)

    def __repr__(self) -> str:
        return masked_repr(self, _AUTH)


@dataclass(frozen=True, slots=True)
class DomainDelete(EppCommand[EmptyResult]):
    """Deletes a domain."""

    operation: ClassVar[str] = "domain:delete"
    mutating: ClassVar[bool] = True

    name: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", idn.normalize(self.name, "domain name"))


@dataclass(frozen=True, slots=True, repr=False)
class DomainUpdate(EppCommand[EmptyResult]):
    """Updates a domain; at least one change (or an extension) is required.

    Within each of the add and remove sets nameservers are host objects or host attributes, not
    both. Statuses are limited to :attr:`StatusCodes.DOMAIN_CLIENT`. ``registrant`` and
    ``auth_info`` are trimmed; blank means "no change".
    """

    operation: ClassVar[str] = "domain:update"
    mutating: ClassVar[bool] = True

    name: str
    _: KW_ONLY
    add_nameservers: Sequence[str] = ()
    remove_nameservers: Sequence[str] = ()
    add_host_attributes: Sequence[DomainHostAttribute] = ()
    remove_host_attributes: Sequence[DomainHostAttribute] = ()
    add_contacts: Sequence[ContactReference] = ()
    remove_contacts: Sequence[ContactReference] = ()
    add_statuses: Sequence[str] = ()
    remove_statuses: Sequence[str] = ()
    registrant: str = ""
    auth_info: str = ""
    extensions: Sequence[CommandExtension] = ()

    def __post_init__(self) -> None:
        set_ = object.__setattr__
        set_(self, "name", idn.normalize(self.name, "domain name"))
        add_ns = _names(self.add_nameservers, "add_nameservers", "nameserver")
        remove_ns = _names(self.remove_nameservers, "remove_nameservers", "nameserver")
        add_attrs = v.to_tuple(self.add_host_attributes, "add_host_attributes")
        remove_attrs = v.to_tuple(self.remove_host_attributes, "remove_host_attributes")
        if (add_ns and add_attrs) or (remove_ns and remove_attrs):
            raise ValueError("domain:ns uses hostObj or hostAttr within each change set")
        add_contacts = v.to_tuple(self.add_contacts, "add_contacts")
        remove_contacts = v.to_tuple(self.remove_contacts, "remove_contacts")
        add_statuses = tuple(
            StatusCodes.domain(s) for s in v.to_tuple(self.add_statuses, "add_statuses")
        )
        remove_statuses = tuple(
            StatusCodes.domain(s) for s in v.to_tuple(self.remove_statuses, "remove_statuses")
        )
        registrant = _registrant(self.registrant)
        auth_info = v.optional(self.auth_info)
        extensions = v.extensions(self.extensions)
        if not (
            add_ns
            or remove_ns
            or add_attrs
            or remove_attrs
            or add_contacts
            or remove_contacts
            or add_statuses
            or remove_statuses
            or registrant
            or auth_info
            or extensions
        ):
            raise ValueError("domain:update has no changes")
        set_(self, "add_nameservers", add_ns)
        set_(self, "remove_nameservers", remove_ns)
        set_(self, "add_host_attributes", add_attrs)
        set_(self, "remove_host_attributes", remove_attrs)
        set_(self, "add_contacts", add_contacts)
        set_(self, "remove_contacts", remove_contacts)
        set_(self, "add_statuses", add_statuses)
        set_(self, "remove_statuses", remove_statuses)
        set_(self, "registrant", registrant)
        set_(self, "auth_info", auth_info)
        set_(self, "extensions", extensions)

    def __repr__(self) -> str:
        return masked_repr(self, _AUTH)


@dataclass(frozen=True, slots=True)
class DomainRenew(EppCommand[DomainRenewResult]):
    """Renews a domain; ``current_expiration`` (a ``datetime.date``) is required."""

    operation: ClassVar[str] = "domain:renew"
    mutating: ClassVar[bool] = True

    name: str
    current_expiration: date
    years: int | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", idn.normalize(self.name, "domain name"))
        if self.current_expiration is None:
            raise ValueError("currentExpiration is required")
        if isinstance(self.current_expiration, datetime) or not isinstance(
            self.current_expiration, date
        ):
            raise TypeError("current_expiration must be a datetime.date")
        _period(self.years, "years must be 1..99 (RFC 5731 pLimitType)")


@dataclass(frozen=True, slots=True, repr=False)
class DomainTransfer(EppCommand[TransferResult]):
    """Requests, approves, rejects, cancels or queries a domain transfer.

    ``auth_info`` (trimmed) is required for a request (RFC 5731 3.2.4); ``auth_info_roid`` needs
    ``auth_info``; ``years`` (1..99) is allowed only with a request.
    """

    operation: ClassVar[str] = "domain:transfer"
    mutating: ClassVar[bool] = True

    action: TransferAction
    name: str
    auth_info: str = ""
    years: int | None = None
    auth_info_roid: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.action, TransferAction):
            raise TypeError("action must be a TransferAction")
        object.__setattr__(self, "name", idn.normalize(self.name, "domain name"))
        auth_info = v.optional(self.auth_info)
        roid = v.optional(self.auth_info_roid)
        if roid and not auth_info:
            raise ValueError("authInfo roid requires authInfo")
        if self.action is TransferAction.REQUEST and not auth_info:
            raise ValueError("domain transfer request requires authInfo")
        if self.years is not None:
            if isinstance(self.years, bool) or not isinstance(self.years, int):
                raise TypeError("years must be an int")
            if not 1 <= self.years <= 99 or self.action is not TransferAction.REQUEST:
                raise ValueError("years must be 1..99 and require a transfer request")
        object.__setattr__(self, "auth_info", auth_info)
        object.__setattr__(self, "auth_info_roid", roid)

    @property
    def is_mutating(self) -> bool:
        """A transfer query reads state only; every other transfer operation changes it."""
        return self.action is not TransferAction.QUERY

    def __repr__(self) -> str:
        return masked_repr(self, _AUTH)
