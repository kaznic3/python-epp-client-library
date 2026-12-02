"""Confirmed registry delegation rule (Java ``RegistryDelegation``).

A nonempty delegation needs at least two distinct nameservers; zero-NS scenarios await a registry
clarification and are left to the server.
"""

from __future__ import annotations

from collections.abc import Iterable

from epp_library import idn
from epp_library.commands.domain import DomainUpdate
from epp_library.commands.values import DomainHostAttribute

__all__ = ["RegistryDelegation", "after_update", "names", "validate"]

_MESSAGE = "Реестр: для делегирования нужны два разных NS"


def _normalized(values: Iterable[str]) -> dict[str, None]:
    """Insertion-ordered set of normalised A-label names."""
    return {idn.normalize(name, "nameserver"): None for name in values}


def names(host_objects: Iterable[str], attributes: Iterable[DomainHostAttribute]) -> frozenset[str]:
    """Combines normalised ``hostObj`` and ``hostAttr`` names.

    Multiple addresses do not add NS identities.

    :returns: distinct A-label names
    """
    result = _normalized(host_objects)
    for host in attributes:
        result[idn.normalize(host.host_name, "nameserver")] = None
    return frozenset(result)


def validate(values: Iterable[str]) -> None:
    """Requires at least two distinct names when delegation is nonempty.

    :param values: NS names; an empty collection preserves the existing zero-NS behaviour
    :raises ValueError: if exactly one distinct NS is supplied
    """
    if len(_normalized(values)) == 1:
        raise ValueError(_MESSAGE)


def after_update(current: Iterable[str], update: DomainUpdate) -> frozenset[str]:
    """Checks the resulting NS set after removal and addition, without issuing an EPP command.

    :param current: current delegated names from a complete ``domain:info`` response
    :param update: intended delta
    :returns: resulting set, possibly empty pending the zero-NS policy clarification
    :raises ValueError: if the final nonempty set has fewer than two NS
    """
    result = _normalized(current)
    for name in names(update.remove_nameservers, update.remove_host_attributes):
        result.pop(name, None)
    for name in names(update.add_nameservers, update.add_host_attributes):
        result[name] = None
    validate(result)
    return frozenset(result)


class RegistryDelegation:
    """Namespace mirroring the Java ``RegistryDelegation`` utility class."""

    __slots__ = ()

    names = staticmethod(names)
    validate = staticmethod(validate)
    after_update = staticmethod(after_update)
