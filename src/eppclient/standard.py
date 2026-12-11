"""Generic RFC 5730-5733 profile for EPP servers without the .KZ registry extensions.

:class:`StandardProfile` (version ``5730``) speaks plain EPP: contact, domain and
host objects, poll, and the standard secDNS-1.1 and rgp-1.0 extensions. It has no registry
extensions, so contact residence details and any other non-standard command extension are
refused. Like the Java RFC command factory (``DefaultEppCommandFactory``), it requires the
contact ``name`` that RFC 5733 makes mandatory in ``postalInfo``.
"""

from __future__ import annotations

from collections.abc import Sequence
from collections.abc import Set as AbstractSet
from typing import Any

from eppclient.command.contact import ContactCreate
from eppclient.command.rules import ContactRules
from eppclient.profile import BaseProfile, EppGreeting, ProfileMatch
from eppclient.xml.codec import BaseCodec
from eppclient.xml.names import (
    CONTACT_NS,
    DOMAIN_NS,
    HOST_NS,
    advertised_standard_extensions,
    supported_object_uris,
)

__all__ = ["STANDARD_OPERATIONS", "StandardCodec", "StandardProfile"]

_STANDARD_VERSION = "5730"

STANDARD_OPERATIONS: frozenset[str] = frozenset(
    {
        "contact:check",
        "contact:create",
        "contact:delete",
        "contact:info",
        "contact:transfer",
        "contact:update",
        "domain:check",
        "domain:create",
        "domain:delete",
        "domain:info",
        "domain:renew",
        "domain:transfer",
        "domain:update",
        "host:check",
        "host:create",
        "host:delete",
        "host:info",
        "host:update",
        "session:poll",
    }
)
"""The 19 operations of the core codec."""


class StandardCodec(BaseCodec):
    """The core codec without profile hooks (standard binding, case-sensitive contact IDs)."""

    def __init__(self, profile_version: str = _STANDARD_VERSION) -> None:
        super().__init__(profile_version)


class StandardProfile(BaseProfile):
    """Plain RFC EPP profile; compatible with any EPP 1.0 server offering a standard object."""

    def __init__(self) -> None:
        self._codec = StandardCodec()
        self._rules = ContactRules.standard()

    @property
    def version(self) -> str:
        return _STANDARD_VERSION

    @property
    def codec(self) -> StandardCodec:
        return self._codec

    @property
    def supported_operations(self) -> AbstractSet[str]:
        return STANDARD_OPERATIONS

    @property
    def contact_rules(self) -> ContactRules:
        """Standard rules: residence details are refused."""
        return self._rules

    def match(self, greeting: EppGreeting) -> ProfileMatch:
        """Needs EPP 1.0 and at least one of the contact, domain and host object URIs."""
        reasons: list[str] = []
        if "1.0" not in greeting.versions:
            reasons.append("server does not advertise EPP 1.0")
        if not any(uri in greeting.object_uris for uri in (CONTACT_NS, DOMAIN_NS, HOST_NS)):
            reasons.append("server advertises none of the contact, domain and host objects")
        return ProfileMatch.incompatible(*reasons) if reasons else ProfileMatch.success()

    def validate(self, command: Any) -> None:
        """Refuses contact residence details (a .KZ registry extension) and a ``contact:create``
        without ``name`` (an organisation alone is a registry relaxation, not RFC 5733).

        :raises ValueError: if the command breaks one of these rules
        """
        super().validate(command)
        if isinstance(command, ContactCreate) and not command.name:
            raise ValueError("contact name is required (RFC 5733 postalInfo)")

    def login_object_uris(self, greeting: EppGreeting) -> Sequence[str]:
        """Every advertised standard object (contact, domain, host order)."""
        return supported_object_uris(greeting.object_uris)

    def login_extension_uris(self, greeting: EppGreeting) -> Sequence[str]:
        """secDNS-1.1 and rgp-1.0 when advertised."""
        return advertised_standard_extensions(greeting.extension_uris)
