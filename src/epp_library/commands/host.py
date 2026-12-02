"""RFC 5732 host commands."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import KW_ONLY, dataclass
from typing import ClassVar

from epp_library import idn
from epp_library.commands import validation as v
from epp_library.commands.base import EppCommand
from epp_library.commands.statuses import StatusCodes
from epp_library.commands.values import HostAddress
from epp_library.responses import CheckResult, CreatedResult, EmptyResult, HostInfoResult

__all__ = ["HostCheck", "HostCreate", "HostDelete", "HostInfo", "HostUpdate"]


@dataclass(frozen=True, slots=True)
class HostCheck(EppCommand[CheckResult]):
    """Checks whether host names are available; names are normalised to A-labels."""

    operation: ClassVar[str] = "host:check"
    mutating: ClassVar[bool] = False

    names: Sequence[str]

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "names",
            tuple(
                idn.normalize(value, "host name")
                for value in v.identifiers(self.names, "host names")
            ),
        )


@dataclass(frozen=True, slots=True)
class HostInfo(EppCommand[HostInfoResult]):
    """Queries host information."""

    operation: ClassVar[str] = "host:info"
    mutating: ClassVar[bool] = False

    name: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", idn.normalize(self.name, "host name"))


@dataclass(frozen=True, slots=True)
class HostDelete(EppCommand[EmptyResult]):
    """Deletes a host."""

    operation: ClassVar[str] = "host:delete"
    mutating: ClassVar[bool] = True

    name: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", idn.normalize(self.name, "host name"))


@dataclass(frozen=True, slots=True)
class HostCreate(EppCommand[CreatedResult]):
    """Creates a host with optional glue addresses."""

    operation: ClassVar[str] = "host:create"
    mutating: ClassVar[bool] = True

    name: str
    addresses: Sequence[HostAddress] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", idn.normalize(self.name, "host name"))
        object.__setattr__(self, "addresses", v.to_tuple(self.addresses, "addresses"))


@dataclass(frozen=True, slots=True)
class HostUpdate(EppCommand[EmptyResult]):
    """Updates a host; at least one change is required.

    Statuses are limited to :attr:`StatusCodes.HOST_CLIENT`. ``new_name`` is normalised; blank
    means "no rename".
    """

    operation: ClassVar[str] = "host:update"
    mutating: ClassVar[bool] = True

    name: str
    _: KW_ONLY
    add_addresses: Sequence[HostAddress] = ()
    remove_addresses: Sequence[HostAddress] = ()
    add_statuses: Sequence[str] = ()
    remove_statuses: Sequence[str] = ()
    new_name: str = ""

    def __post_init__(self) -> None:
        set_ = object.__setattr__
        set_(self, "name", idn.normalize(self.name, "host name"))
        add_addresses = v.to_tuple(self.add_addresses, "add_addresses")
        remove_addresses = v.to_tuple(self.remove_addresses, "remove_addresses")
        add_statuses = tuple(
            StatusCodes.host(s) for s in v.to_tuple(self.add_statuses, "add_statuses")
        )
        remove_statuses = tuple(
            StatusCodes.host(s) for s in v.to_tuple(self.remove_statuses, "remove_statuses")
        )
        new_name = (
            idn.normalize(self.new_name, "new host name") if v.optional(self.new_name) else ""
        )
        if not (add_addresses or remove_addresses or add_statuses or remove_statuses or new_name):
            raise ValueError("host:update has no changes")
        set_(self, "add_addresses", add_addresses)
        set_(self, "remove_addresses", remove_addresses)
        set_(self, "add_statuses", add_statuses)
        set_(self, "remove_statuses", remove_statuses)
        set_(self, "new_name", new_name)
