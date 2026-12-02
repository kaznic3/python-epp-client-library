"""The KazNIC profile ``kaznic:2026`` (label ``v1``; Java ``Kaznic2026Profile``).

The single profile of the KazNIC documentation release 01.06.2026: the RFC 5730-5733 commands,
secDNS-1.1 and rgp-1.0, the KazNIC extensions contact-ext, kz-law-ext, srvloc and account, and the
registry rules of :mod:`kaznic_epp.kaznic.validation`. Each extension is accepted under every URI
form the registry documents use in greeting examples; the first form the server advertises is
used on the wire.
"""

from __future__ import annotations

from collections.abc import Sequence
from collections.abc import Set as AbstractSet
from typing import Any, ClassVar

from kaznic_epp.commands.contact import ContactCreate, ContactUpdate
from kaznic_epp.commands.rules import ContactRules
from kaznic_epp.kaznic import validation, wire
from kaznic_epp.kaznic.account import KAZNIC_PROFILE_ID, AccountInfo, AccountItem
from kaznic_epp.kaznic.codec import KaznicCodec
from kaznic_epp.profile import BaseProfile, EppGreeting, ProfileId, ProfileMatch
from kaznic_epp.standard import STANDARD_OPERATIONS
from kaznic_epp.xml import session_xml
from kaznic_epp.xml.names import (
    CONTACT_NS,
    advertised_standard_extensions,
    supported_object_uris,
)

__all__ = ["KAZNIC_PROFILE_ID", "KaznicProfile"]


class KaznicProfile(BaseProfile):
    """KazNIC 2026 profile; stateless, so one instance may serve any number of sessions."""

    ID: ClassVar[ProfileId] = KAZNIC_PROFILE_ID
    CONTACT_EXTENSION_ALIASES: ClassVar[tuple[str, ...]] = wire.CONTACT_EXTENSION_ALIASES
    KZ_LAW_EXTENSION_2_ALIASES: ClassVar[tuple[str, ...]] = wire.KZ_LAW_EXTENSION_2_ALIASES
    KZ_LAW_EXTENSION_1_ALIASES: ClassVar[tuple[str, ...]] = wire.KZ_LAW_EXTENSION_1_ALIASES
    KZ_LAW_EXTENSION_ALIASES: ClassVar[tuple[str, ...]] = wire.KZ_LAW_EXTENSION_ALIASES
    SERVER_LOCATION_ALIASES: ClassVar[tuple[str, ...]] = wire.SERVER_LOCATION_ALIASES
    ACCOUNT_ALIASES: ClassVar[tuple[str, ...]] = wire.ACCOUNT_ALIASES
    OPERATIONS: ClassVar[frozenset[str]] = STANDARD_OPERATIONS | {"account:info"}

    def __init__(self) -> None:
        self._codec = KaznicCodec(KAZNIC_PROFILE_ID)
        # Appendix 1: residenceDetails is required for a contact that is (or becomes) a
        # registrant; other contacts may omit it. Only the server knows which contacts those are.
        self._rules = ContactRules(residence_allowed=True, residence_required=False)

    @property
    def id(self) -> ProfileId:
        return KAZNIC_PROFILE_ID

    @property
    def version_label(self) -> str:
        """``v1``, the label used in the configuration."""
        return "v1"

    @property
    def priority(self) -> int:
        """2026, the documentation release year (orders profiles of one family)."""
        return 2026

    @property
    def codec(self) -> KaznicCodec:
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
        """KazNIC registry rules (zones, delegation, Latin contact data, residence details).

        :raises ValueError: if the command breaks a registry rule or ``account:info`` was built
            for another profile
        """
        if isinstance(command, AccountInfo) and command.profile_id != KAZNIC_PROFILE_ID:
            raise ValueError(
                f"Command profile {command.profile_id} does not match session {KAZNIC_PROFILE_ID}"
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
        """One advertised URI per KazNIC extension, then the advertised secDNS and RGP URIs."""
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
        """KazNIC rejects the RFC hello frame with 2000, so hello goes inside ``<command>``."""
        return session_xml.command_hello()

    def account_info(self, *items: AccountItem) -> AccountInfo:
        """``account:info`` for this profile (Java ``KaznicCommandFactory.accountInfo``)."""
        return AccountInfo.of(KAZNIC_PROFILE_ID, *items)

    @staticmethod
    def advertises(greeting: EppGreeting, aliases: Sequence[str]) -> bool:
        """True when the server advertises one of the URI forms of an extension."""
        return wire.advertises(greeting, aliases)

    def __repr__(self) -> str:
        return f"KaznicProfile({KAZNIC_PROFILE_ID})"
