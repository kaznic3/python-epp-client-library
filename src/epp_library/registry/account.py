"""Registry account-1.0 ``<info><account:info>`` command and result (Java ``AccountInfo``).

Value types only; the registry codec writes and reads the XML.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence, Set
from dataclasses import dataclass
from decimal import Decimal
from enum import Enum
from typing import ClassVar

from epp_library.commands.base import EppCommand
from epp_library.profile import ProfileId

__all__ = ["REGISTRY_PROFILE_ID", "AccountInfo", "AccountInfoResult", "AccountItem", "LockedDomain"]

REGISTRY_PROFILE_ID = ProfileId("registry", "2026")
"""Exact identifier ``registry:2026``; the configuration may also use the label ``v1``."""


class AccountItem(Enum):
    """Element of ``account:info`` that the request asks for; the value is its local name."""

    BALANCE = "balance"
    """Current balance."""
    CREDIT_LIMIT = "creditLimit"
    """Credit allowed beyond the balance."""
    LOCKED_AMOUNT = "lockedAmount"
    """Total amount held for operations still being executed."""
    LOCKED_DOMAINS = "lockedDomains"
    """Per-domain breakdown of the locked amount; returned only when requested."""

    @property
    def element(self) -> str:
        """Local name of the request element in the account namespace."""
        return str(self.value)


@dataclass(frozen=True, slots=True)
class AccountInfo(EppCommand["AccountInfoResult"]):
    """Registrar balance, credit limit, locked amount and the domains the amount is locked for.

    With no items the server returns balance, credit limit and locked amount.

    :param profile_id: registry profile used to encode the request, ``registry:2026`` by default
    :param items: account information items requested; ``None`` or empty asks for the server
        defaults
    :raises TypeError: if the profile or an item is ``None`` or of the wrong type
    """

    operation: ClassVar[str] = "account:info"
    mutating: ClassVar[bool] = False
    Item: ClassVar[type[AccountItem]] = AccountItem

    profile_id: ProfileId = REGISTRY_PROFILE_ID
    items: Set[AccountItem] = frozenset()

    def __post_init__(self) -> None:
        if self.profile_id is None:
            raise TypeError("profileId")
        values = () if self.items is None else tuple(self.items)
        for value in values:
            if not isinstance(value, AccountItem):
                raise TypeError("item")
        object.__setattr__(self, "items", frozenset(values))

    @property
    def ordered_items(self) -> tuple[AccountItem, ...]:
        """The requested items in declaration (schema) order."""
        return tuple(item for item in AccountItem if item in self.items)

    @classmethod
    def of(cls, profile_id: ProfileId, *items: AccountItem) -> AccountInfo:
        """Requests the given items (Java ``Builder.item``)."""
        return cls(profile_id, frozenset(items))

    @classmethod
    def all(cls, profile_id: ProfileId = REGISTRY_PROFILE_ID) -> AccountInfo:
        """Requests every element including the list of locked domains (Java ``Builder.all``)."""
        return cls(profile_id, frozenset(AccountItem))


@dataclass(frozen=True, slots=True)
class LockedDomain:
    """One domain under an executed registration and the amount locked for it.

    :param domain: domain name the amount is locked for
    :param period: registration period as the registry reports it; ``None`` when absent
    :param amount: amount locked for the domain; ``None`` when absent
    """

    domain: str
    period: int | None = None
    amount: Decimal | None = None


@dataclass(frozen=True, slots=True)
class AccountInfoResult:
    """``account:infData``; amounts are ``None`` when not requested or not returned.

    Amounts are :class:`decimal.Decimal` so that ``str()`` keeps the registry's form, like Java
    ``BigDecimal.toString`` (``"1.0E+3"``, ``"-12.3400"``).

    :param balance: registrar balance on the account
    :param credit_limit: credit the registry allows beyond the balance
    :param locked_amount: total amount held for registrations still being executed
    :param locked_domains: per-domain breakdown of the locked amount; empty when not returned
    """

    balance: Decimal | None = None
    credit_limit: Decimal | None = None
    locked_amount: Decimal | None = None
    locked_domains: Sequence[LockedDomain] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "locked_domains", _tuple(self.locked_domains))


def _tuple(values: Iterable[LockedDomain] | None) -> tuple[LockedDomain, ...]:
    if values is None:
        return ()
    result = tuple(values)
    if any(item is None for item in result):
        raise TypeError("lockedDomains must not contain None")
    return result
