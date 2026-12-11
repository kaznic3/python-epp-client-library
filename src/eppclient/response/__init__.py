"""Typed response data (Java package ``response``).

All values are frozen dataclasses. Sequences are stored as tuples (``None`` and lists are accepted
and converted); instants are timezone-aware UTC :class:`~datetime.datetime` values or ``None``
when the server omitted them. Authorization information is never copied into a result.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import TypeVar

__all__ = [
    "Availability",
    "CheckResult",
    "ContactCreateResult",
    "ContactInfoResult",
    "CreatedResult",
    "DomainInfoResult",
    "DomainRenewResult",
    "EmptyResult",
    "HostInfoResult",
    "PendingActionResult",
    "PollResult",
    "TransferResult",
]

T = TypeVar("T")


def _tuple(value: Iterable[T] | None) -> tuple[T, ...]:
    return () if value is None else tuple(value)


def _freeze(instance: object, *names: str) -> None:
    for name in names:
        object.__setattr__(instance, name, _tuple(getattr(instance, name)))


@dataclass(frozen=True, slots=True)
class Availability:
    """One ``check`` item: identifier, availability and the optional server reason."""

    id: str
    available: bool
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class CheckResult:
    """Result of ``domain:check``, ``contact:check`` and ``host:check``."""

    items: tuple[Availability, ...] = ()

    def __post_init__(self) -> None:
        _freeze(self, "items")


@dataclass(frozen=True, slots=True)
class ContactCreateResult:
    """Result of ``contact:create``."""

    id: str
    created_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class CreatedResult:
    """Result of ``domain:create`` and ``host:create``."""

    id: str
    created_at: datetime | None = None
    expires_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class DomainRenewResult:
    """Result of ``domain:renew``."""

    name: str
    expires_at: datetime | None = None


class EmptyResult(Enum):
    """Result of commands without response data (delete, update)."""

    INSTANCE = "instance"


@dataclass(frozen=True, slots=True)
class ContactInfoResult:
    """Typed ``contact:info`` data (the ``int`` postal info, or the only one returned)."""

    id: str
    roid: str | None = None
    name: str | None = None
    organization: str | None = None
    streets: tuple[str, ...] = ()
    city: str | None = None
    province: str | None = None
    postal_code: str | None = None
    country: str | None = None
    voice: str | None = None
    fax: str | None = None
    email: str | None = None
    residence_details: ResidenceDetails | None = None
    statuses: tuple[str, ...] = ()
    sponsoring_client_id: str = ""

    def __post_init__(self) -> None:
        _freeze(self, "streets", "statuses")
        if self.sponsoring_client_id is None:
            object.__setattr__(self, "sponsoring_client_id", "")

    def linked(self) -> bool:
        """Whether the contact carries the ``linked`` status."""
        return "linked" in self.statuses


@dataclass(frozen=True, slots=True)
class DomainInfoResult:
    """Typed ``domain:info`` data; authorization information is intentionally excluded.

    ``created_at_text`` preserves the registry's original creation-time text. Profile-specific
    extension data is available through :meth:`extension`.
    """

    @dataclass(frozen=True, slots=True)
    class Contact:
        """A ``domain:contact`` reference."""

        type: str
        id: str

    @dataclass(frozen=True, slots=True)
    class Address:
        """A ``domain:hostAddr`` glue address."""

        value: str
        ip_version: str

    @dataclass(frozen=True, slots=True)
    class NameServerAttribute:
        """A ``domain:hostAttr`` nameserver with its addresses."""

        host_name: str
        addresses: tuple[DomainInfoResult.Address, ...] = ()

        def __post_init__(self) -> None:
            _freeze(self, "addresses")

    @dataclass(frozen=True, slots=True)
    class SignatureHash:
        """Metadata of a registrant signature; the server returns only its SHA-256."""

        action_type: str | None = None
        doc_spec_alg: str | None = None
        signer_role: str | None = None
        sha256: str | None = None

    @dataclass(frozen=True, slots=True)
    class LegalInfo:
        """Registry legal information: registration purpose and signature hashes."""

        registration_purpose: str = ""
        signatures: tuple[DomainInfoResult.SignatureHash, ...] = ()

        def __post_init__(self) -> None:
            if self.registration_purpose is None:
                object.__setattr__(self, "registration_purpose", "")
            _freeze(self, "signatures")

    @dataclass(frozen=True, slots=True)
    class Key:
        """A returned ``secDNS:keyData`` (unvalidated server data)."""

        flags: int | None = None
        protocol: int | None = None
        algorithm: int | None = None
        public_key: str | None = None

    @dataclass(frozen=True, slots=True)
    class Ds:
        """A returned ``secDNS:dsData`` (unvalidated server data)."""

        key_tag: int | None = None
        algorithm: int | None = None
        digest_type: int | None = None
        digest: str | None = None
        key_data: DomainInfoResult.Key | None = None

    @dataclass(frozen=True, slots=True)
    class SecDnsInfo:
        """Returned ``secDNS:infData``."""

        max_sig_life: int | None = None
        ds_data: tuple[DomainInfoResult.Ds, ...] = ()
        key_data: tuple[DomainInfoResult.Key, ...] = ()

        def __post_init__(self) -> None:
            _freeze(self, "ds_data", "key_data")

    name: str
    roid: str | None = None
    statuses: tuple[str, ...] = ()
    registrant: str | None = None
    contacts: tuple[DomainInfoResult.Contact, ...] = ()
    nameservers: tuple[str, ...] = ()
    subordinate_hosts: tuple[str, ...] = ()
    sponsoring_client_id: str | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None
    expires_at: datetime | None = None
    legal_info: DomainInfoResult.LegalInfo | None = None
    created_at_text: str = ""
    sec_dns: DomainInfoResult.SecDnsInfo | None = None
    rgp_statuses: tuple[str, ...] = ()
    extensions: tuple[object, ...] = ()
    name_server_attributes: tuple[DomainInfoResult.NameServerAttribute, ...] = ()

    def __post_init__(self) -> None:
        _freeze(
            self,
            "statuses",
            "contacts",
            "nameservers",
            "subordinate_hosts",
            "rgp_statuses",
            "extensions",
            "name_server_attributes",
        )
        if self.created_at_text is None:
            object.__setattr__(self, "created_at_text", "")

    def extension(self, kind: type[T]) -> T | None:
        """The first extension value of the given type, or ``None``."""
        for value in self.extensions:
            if isinstance(value, kind):
                return value
        return None


@dataclass(frozen=True, slots=True)
class HostInfoResult:
    """Typed ``host:info`` data."""

    name: str
    roid: str | None = None
    statuses: tuple[str, ...] = ()
    addresses: tuple[HostAddress, ...] = ()
    sponsoring_client: str | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None

    def __post_init__(self) -> None:
        _freeze(self, "statuses", "addresses")


@dataclass(frozen=True, slots=True)
class PendingActionResult:
    """``panData`` of a poll message announcing the outcome of a pending action."""

    name: str
    success: bool
    client_transaction_id: str | None = None
    server_transaction_id: str | None = None
    acted_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class TransferResult:
    """``trnData`` of a transfer command or poll message."""

    id: str
    status: str | None = None
    requested_by: str | None = None
    requested_at: datetime | None = None
    acted_by: str | None = None
    action_due_at: datetime | None = None
    expires_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class PollResult:
    """A poll reply: queue state, the message and its optional object data.

    ``raw_object_xml`` keeps the ``resData`` XML of the message; ``data`` is the typed
    object decoded from it (for example :class:`TransferResult` or :class:`PendingActionResult`)
    or ``None``.
    """

    count: int
    message_id: str | None = None
    message: str | None = None
    queued_at: datetime | None = None
    raw_object_xml: str | None = None
    data: object = None


# Imported last on purpose, to avoid an import cycle with the commands package.
from eppclient.command.values import HostAddress, ResidenceDetails
