"""RFC 5733 contact commands."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import KW_ONLY, dataclass
from typing import ClassVar

from eppclient.command import validation as v
from eppclient.command.base import CommandExtension, EppCommand, masked_repr
from eppclient.command.statuses import StatusCodes
from eppclient.command.values import (
    Disclose,
    PostalInfo,
    ResidenceDetails,
    TransferAction,
)
from eppclient.response import (
    CheckResult,
    ContactCreateResult,
    ContactInfoResult,
    EmptyResult,
    TransferResult,
)

__all__ = [
    "ContactCheck",
    "ContactCreate",
    "ContactDelete",
    "ContactInfo",
    "ContactTransfer",
    "ContactUpdate",
]

_AUTH = frozenset({"auth_info"})


@dataclass(frozen=True, slots=True)
class ContactCheck(EppCommand[CheckResult]):
    """Checks whether contact identifiers are available."""

    operation: ClassVar[str] = "contact:check"
    mutating: ClassVar[bool] = False

    ids: Sequence[str]

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "ids",
            tuple(
                v.client_identifier(value, "contact ID")
                for value in v.identifiers(self.ids, "contact IDs")
            ),
        )


@dataclass(frozen=True, slots=True, repr=False)
class ContactInfo(EppCommand[ContactInfoResult]):
    """Queries contact information; ``auth_info`` requests protected details (kept as given)."""

    operation: ClassVar[str] = "contact:info"
    mutating: ClassVar[bool] = False

    id: str
    auth_info: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", v.client_identifier(self.id, "contact id"))
        object.__setattr__(self, "auth_info", "" if self.auth_info is None else self.auth_info)

    def __repr__(self) -> str:
        return masked_repr(self, _AUTH)


@dataclass(frozen=True, slots=True)
class ContactDelete(EppCommand[EmptyResult]):
    """Deletes a contact object."""

    operation: ClassVar[str] = "contact:delete"
    mutating: ClassVar[bool] = True

    id: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", v.client_identifier(self.id, "contact id"))


@dataclass(frozen=True, slots=True, repr=False)
class ContactCreate(EppCommand[ContactCreateResult]):
    """Creates a contact with one ``int`` postal info and an optional ``loc`` one.

    Name or organisation is required; city, country, e-mail and ``auth_info`` are required.
    ``auth_info`` is validated as non-blank but sent exactly as given (not trimmed). Residence
    details are validated as a value here; whether the selected profile allows or requires them
    is checked by the profile through :meth:`ContactRules.validate`.
    """

    operation: ClassVar[str] = "contact:create"
    mutating: ClassVar[bool] = True

    id: str
    _: KW_ONLY
    name: str = ""
    organization: str = ""
    streets: Sequence[str] = ()
    city: str = ""
    province: str = ""
    postal_code: str = ""
    country: str = ""
    local_postal_info: PostalInfo | None = None
    voice: str = ""
    fax: str = ""
    email: str = ""
    auth_info: str = ""
    disclose: Disclose | None = None
    residence_details: ResidenceDetails | None = None
    extensions: Sequence[CommandExtension] = ()

    def __post_init__(self) -> None:
        set_ = object.__setattr__
        set_(self, "id", v.client_identifier(self.id, "contact id"))
        name = v.postal_line(self.name, "name")
        organization = v.postal_line(self.organization, "org")
        if not name and not organization:
            raise ValueError("name or org is required")
        set_(self, "name", name)
        set_(self, "organization", organization)
        streets = tuple(
            v.postal_line(v.required(value, "street"), "street")
            for value in v.to_tuple(self.streets, "streets")
        )
        if len(streets) > 3:
            raise ValueError("At most three streets are allowed")
        set_(self, "streets", streets)
        set_(self, "city", v.required(v.postal_line(self.city, "city"), "city"))
        set_(self, "province", v.postal_line(self.province, "sp"))
        set_(self, "postal_code", v.postal_code(self.postal_code))
        set_(self, "country", v.country(self.country, "country"))
        local = self.local_postal_info
        if local is not None:
            if local.type != "loc":
                raise ValueError("Additional postalInfo must have type loc")
            if not local.has_address():
                raise ValueError("loc postalInfo requires an address")
        set_(self, "voice", v.phone(self.voice, "voice"))
        set_(self, "fax", v.phone(self.fax, "fax"))
        set_(self, "email", v.email(self.email))
        v.required(self.auth_info, "authInfo")
        set_(self, "extensions", v.extensions(self.extensions))

    def __repr__(self) -> str:
        return masked_repr(self, _AUTH)


@dataclass(frozen=True, slots=True, repr=False)
class ContactUpdate(EppCommand[EmptyResult]):
    """Updates a contact. ``None`` means "no change" for every optional field.

    Statuses are limited to :attr:`StatusCodes.CONTACT_CLIENT`; at most one ``int`` and one
    ``loc`` postal info. ``voice``/``fax`` may be ``""`` to clear the value. ``auth_info`` is not
    trimmed: a blank value clears the authorization info (``<contact:null/>``), anything else is
    sent as the new password. Residence details travel as an extension, see
    :meth:`residence_details`.
    """

    operation: ClassVar[str] = "contact:update"
    mutating: ClassVar[bool] = True

    id: str
    _: KW_ONLY
    add_statuses: Sequence[str] = ()
    remove_statuses: Sequence[str] = ()
    postal_info: Sequence[PostalInfo] = ()
    voice: str | None = None
    fax: str | None = None
    email: str | None = None
    auth_info: str | None = None
    disclose: Disclose | None = None
    extensions: Sequence[CommandExtension] = ()

    def __post_init__(self) -> None:
        set_ = object.__setattr__
        set_(self, "id", v.client_identifier(self.id, "contact ID"))
        add = tuple(StatusCodes.contact(s) for s in v.to_tuple(self.add_statuses, "add_statuses"))
        remove = tuple(
            StatusCodes.contact(s) for s in v.to_tuple(self.remove_statuses, "remove_statuses")
        )
        set_(self, "add_statuses", add)
        set_(self, "remove_statuses", remove)
        postal = v.to_tuple(self.postal_info, "postal_info")
        if len(postal) > 2 or len({item.type for item in postal}) != len(postal):
            raise ValueError("At most one int and one loc postalInfo")
        set_(self, "postal_info", postal)
        if self.voice is not None:
            set_(self, "voice", v.phone(self.voice, "voice"))
        if self.fax is not None:
            set_(self, "fax", v.phone(self.fax, "fax"))
        if self.email is not None:
            set_(self, "email", v.email(self.email))
        extensions = v.extensions(self.extensions)
        set_(self, "extensions", extensions)
        if (
            not add
            and not remove
            and not postal
            and self.voice is None
            and self.fax is None
            and self.email is None
            and self.auth_info is None
            and self.disclose is None
            and not extensions
        ):
            raise ValueError("contact:update has no changes")

    def residence_details(self) -> ResidenceDetails | None:
        """The first :class:`ResidenceDetails` among :attr:`extensions`, if any."""
        for extension in self.extensions:
            if isinstance(extension, ResidenceDetails):
                return extension
        return None

    def __repr__(self) -> str:
        return masked_repr(self, _AUTH)


@dataclass(frozen=True, slots=True, repr=False)
class ContactTransfer(EppCommand[TransferResult]):
    """Requests, approves, rejects, cancels or queries a contact transfer.

    ``auth_info`` is trimmed and required for :attr:`TransferAction.REQUEST` (RFC 5733 3.2.4).
    """

    operation: ClassVar[str] = "contact:transfer"
    mutating: ClassVar[bool] = True

    action: TransferAction
    id: str
    auth_info: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.action, TransferAction):
            raise TypeError("action must be a TransferAction")
        object.__setattr__(self, "id", v.client_identifier(self.id, "contact ID"))
        auth_info = v.optional(self.auth_info)
        if self.action is TransferAction.REQUEST and not auth_info:
            raise ValueError("contact transfer request requires authInfo")
        object.__setattr__(self, "auth_info", auth_info)

    @property
    def is_mutating(self) -> bool:
        """A transfer query reads state only; every other transfer operation changes it."""
        return self.action is not TransferAction.QUERY

    def __repr__(self) -> str:
        return masked_repr(self, _AUTH)
