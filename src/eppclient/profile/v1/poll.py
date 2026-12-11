"""Registry-initiated poll messages of the registry poll extension (Java ``RegistryNotice``).

poll_response_ext_1.0: status changes and deletions made by the registry, delivered as
``domain:chgData`` and ``domain:delData``. Value types only; the registry codec reads the XML.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime

__all__ = ["DomainChange", "DomainDeletion", "RegistryNotice", "Status"]


class RegistryNotice:
    """Base of the registry notices (Java sealed interface).

    Every notice has ``domain`` (the domain the registry acted on) and ``operation_date`` (when
    the registry performed the operation, UTC; ``None`` when absent or malformed).
    """

    __slots__ = ()

    domain: str
    operation_date: datetime | None


@dataclass(frozen=True, slots=True)
class Status:
    """One domain status in a registry change notice.

    :param code: EPP status code, such as ``serverHold``
    :param description: reason given by the registry; may be empty
    """

    code: str
    description: str = ""


@dataclass(frozen=True, slots=True)
class DomainChange(RegistryNotice):
    """Statuses added or removed by the registry; added ones may carry a description."""

    domain: str
    operation_date: datetime | None
    added: Sequence[Status] = ()
    removed: Sequence[Status] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "added", _tuple(self.added, "added"))
        object.__setattr__(self, "removed", _tuple(self.removed, "removed"))


@dataclass(frozen=True, slots=True)
class DomainDeletion(RegistryNotice):
    """The registry deleted the domain."""

    domain: str
    operation_date: datetime | None


def _tuple(values: Iterable[Status] | None, name: str) -> tuple[Status, ...]:
    if values is None:
        return ()
    result = tuple(values)
    if any(item is None for item in result):
        raise TypeError(f"{name} must not contain None")
    return result
