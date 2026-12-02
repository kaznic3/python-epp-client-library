"""Status values a client may add or remove (Java ``StatusCodes``).

RFC 5731 2.3, RFC 5732 2.3 and RFC 5733 2.2 reserve every ``server*``, ``pending*``, ``ok``,
``linked`` and ``inactive`` value for the server; registry-specific statuses such as
``registrantIdentityVerified`` are also set only by the registry.
"""

from __future__ import annotations

from typing import ClassVar

from epp_library.commands.validation import required

__all__ = ["StatusCodes"]


def _check(value: str | None, allowed: frozenset[str], object_name: str) -> str:
    status = required(value, "status")
    if status not in allowed:
        raise ValueError(
            f"Status {status} cannot be set by a client on a {object_name}; "
            f"allowed: [{', '.join(sorted(allowed))}]"
        )
    return status


class StatusCodes:
    """Client-settable status sets and their validators."""

    __slots__ = ()

    DOMAIN_CLIENT: ClassVar[frozenset[str]] = frozenset(
        {
            "clientDeleteProhibited",
            "clientHold",
            "clientRenewProhibited",
            "clientTransferProhibited",
            "clientUpdateProhibited",
        }
    )
    """Domain statuses a client may add or remove."""

    CONTACT_CLIENT: ClassVar[frozenset[str]] = frozenset(
        {"clientDeleteProhibited", "clientTransferProhibited", "clientUpdateProhibited"}
    )
    """Contact statuses a client may add or remove."""

    HOST_CLIENT: ClassVar[frozenset[str]] = frozenset(
        {"clientDeleteProhibited", "clientUpdateProhibited"}
    )
    """Host statuses a client may add or remove."""

    @staticmethod
    def domain(value: str | None) -> str:
        """Validates a client-settable domain status."""
        return _check(value, StatusCodes.DOMAIN_CLIENT, "domain")

    @staticmethod
    def contact(value: str | None) -> str:
        """Validates a client-settable contact status."""
        return _check(value, StatusCodes.CONTACT_CLIENT, "contact")

    @staticmethod
    def host(value: str | None) -> str:
        """Validates a client-settable host status."""
        return _check(value, StatusCodes.HOST_CLIENT, "host")
