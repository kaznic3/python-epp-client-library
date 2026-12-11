"""The .KZ registry profile ``v1`` (Java ``Profile``).

The single profile of the registry documentation release 01.06.2026: the RFC 5730-5733 commands,
secDNS-1.1 and rgp-1.0, the registry extensions contact-ext, kz-law-ext, srvloc and account, and
the registry rules of :mod:`eppclient.profile.v1.validation`. Each extension is accepted under
every URI form the registry documents use in greeting examples; the first form the server
advertises is used on the wire.
"""

from __future__ import annotations

from collections.abc import Sequence
from collections.abc import Set as AbstractSet
from typing import Any, ClassVar

from eppclient.command.contact import ContactCreate, ContactUpdate
from eppclient.command.rules import ContactRules
from eppclient.profile import BaseProfile, EppGreeting, ProfileMatch
from eppclient.profile.v1 import validation, wire
from eppclient.profile.v1.account import AccountInfo, AccountItem
from eppclient.profile.v1.codec import Codec
from eppclient.standard import STANDARD_OPERATIONS
from eppclient.xml import session_xml
from eppclient.xml.names import (
    CONTACT_NS,
    advertised_standard_extensions,
    supported_object_uris,
)

__all__ = ["Profile"]


class Profile(BaseProfile):
    """.KZ registry profile ``v1`` (documentation release 2026).

    The profile is a stateless value: create it with ``Profile()`` wherever one is needed (one
    instance may also serve any number of sessions). All instances are equal, so compare them with
    ``==``, never with ``is``; the instance :meth:`ProfileRegistry.discover` creates equals any
    other.
    """

    VERSION: ClassVar[str] = "v1"
    CONTACT_EXTENSION_ALIASES: ClassVar[tuple[str, ...]] = wire.CONTACT_EXTENSION_ALIASES
    KZ_LAW_EXTENSION_2_ALIASES: ClassVar[tuple[str, ...]] = wire.KZ_LAW_EXTENSION_2_ALIASES
    KZ_LAW_EXTENSION_1_ALIASES: ClassVar[tuple[str, ...]] = wire.KZ_LAW_EXTENSION_1_ALIASES
    KZ_LAW_EXTENSION_ALIASES: ClassVar[tuple[str, ...]] = wire.KZ_LAW_EXTENSION_ALIASES
    SERVER_LOCATION_ALIASES: ClassVar[tuple[str, ...]] = wire.SERVER_LOCATION_ALIASES
    ACCOUNT_ALIASES: ClassVar[tuple[str, ...]] = wire.ACCOUNT_ALIASES
    OPERATIONS: ClassVar[frozenset[str]] = STANDARD_OPERATIONS | {"account:info"}

    def __init__(self) -> None:
        self._codec = Codec(self.VERSION)
        # Appendix 1: residenceDetails is required for a contact that is (or becomes) a
        # registrant; other contacts may omit it. Only the server knows which contacts those are.
        self._rules = ContactRules(residence_allowed=True, residence_required=False)


    @property
    def version(self) -> str:
        return self.VERSION

    @property
    def priority(self) -> int:
        """2026, the documentation release year (orders profile generations)."""
        return 2026

    @property
    def codec(self) -> Codec:
        return self._codec

    @property
    def contact_rules(self) -> ContactRules:
        """Residence details are allowed and optional."""
        return self._rules

    @property
    def supported_operations(self) -> AbstractSet[str]:
        """The 19 RFC operations plus ``account:info``."""
        return self.OPERATIONS

    def match(self, greeting: EppGreeting) -> ProfileMatch:
        """Needs EPP 1.0, the contact object and one URI form of contact-ext-1.0."""
        reasons: list[str] = []
        if "1.0" not in greeting.versions:
            reasons.append("server does not advertise EPP 1.0")
        if CONTACT_NS not in greeting.object_uris:
            reasons.append(f"server does not advertise {CONTACT_NS}")
        if not wire.advertises(greeting, wire.CONTACT_EXTENSION_ALIASES):
            reasons.append("server does not advertise a supported contact-ext-1.0 URI")
        return ProfileMatch.incompatible(*reasons) if reasons else ProfileMatch.success()

    def validate(self, command: Any) -> None:
        """.KZ registry rules (zones, delegation, Latin contact data, residence details).

        :raises ValueError: if the command breaks a registry rule or ``account:info`` was built
            for another profile
        """
        if isinstance(command, AccountInfo) and command.profile.version != self.version:
            raise ValueError(
                f"Command profile {command.profile.version} does not match session "
                f"{self.version}"
            )
        if isinstance(command, ContactCreate):
            self._rules.validate(command.residence_details)
        elif isinstance(command, ContactUpdate):
            self._rules.validate(command.residence_details())
        validation.validate(command)

    def login_object_uris(self, greeting: EppGreeting) -> Sequence[str]:
        """Every advertised standard object namespace: contact, domain and host."""
        return supported_object_uris(greeting.object_uris)

    def login_extension_uris(self, greeting: EppGreeting) -> Sequence[str]:
        """One advertised URI per registry extension, then the advertised secDNS and RGP URIs."""
        uris = [
            uri
            for uri in (
                wire.matching_extension(greeting, aliases)
                for aliases in (
                    wire.CONTACT_EXTENSION_ALIASES,
                    wire.KZ_LAW_EXTENSION_ALIASES,
                    wire.SERVER_LOCATION_ALIASES,
                    wire.ACCOUNT_ALIASES,
                )
            )
            if uri is not None
        ]
        uris.extend(advertised_standard_extensions(greeting.extension_uris))
        return tuple(uris)

    def hello_request(self) -> str:
        """The registry answers the RFC hello frame with 2000, so hello goes in ``<command>``."""
        return session_xml.command_hello()

    def account_info(self, *items: AccountItem) -> AccountInfo:
        """``account:info`` for this profile (Java ``CommandFactory.accountInfo``)."""
        return AccountInfo.of(self, *items)

    @staticmethod
    def advertises(greeting: EppGreeting, aliases: Sequence[str]) -> bool:
        """True when the server advertises one of the URI forms of an extension."""
        return wire.advertises(greeting, aliases)

    def __eq__(self, other: object) -> bool:
        """Profiles of this class are stateless, so any two instances are interchangeable."""
        return isinstance(other, Profile)

    def __hash__(self) -> int:
        return hash(self.VERSION)
