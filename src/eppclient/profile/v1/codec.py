"""Wire codec of the registry documentation release 01.06.2026 (Java ``Codec``).

Adds to the core codec:

* contact-ext residence details on ``contact:create`` and ``contact:update`` and in
  ``contact:info``;
* kz-law-ext registration purpose on ``domain:create``/``domain:update`` and digital signatures on
  ``domain:update`` (2.0, with a fallback to 1.0 that carries only a purpose of at most 255
  characters), and the purpose and signature hashes in ``domain:info``;
* srvloc server location on ``domain:create``/``domain:update`` and in ``domain:info``;
* the ``account:info`` command;
* registry poll notices ``domain:chgData`` and ``domain:delData``;
* contact handles compared without regard to letter case;
* every registry extension namespace accepted under all URI forms of the registry documents.

Failures at encoding time: an extension the server does not advertise, or one that needs
kz-law-ext 2.0 while only 1.0 is advertised, raises :class:`UnsupportedCommandError`; an
extension attached to the wrong command or repeated raises ``ValueError`` (Java
``EppClientException`` in both cases).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, TypeVar

from lxml import etree

from eppclient._compat import java_trim, utf16_len
from eppclient.command.base import CommandExtension, EppCommand
from eppclient.command.contact import ContactCreate, ContactUpdate
from eppclient.command.domain import DomainCreate, DomainUpdate
from eppclient.command.values import ResidenceDetails
from eppclient.errors import UnsupportedCommandError
from eppclient.profile import EppGreeting
from eppclient.profile.v1 import wire
from eppclient.profile.v1.account import AccountInfo
from eppclient.profile.v1.extensions import RegistrationPurpose, ServerLocation
from eppclient.profile.v1.poll import DomainChange, DomainDeletion, Status
from eppclient.profile.v1.signature import DigitalSignature
from eppclient.response import DomainInfoResult
from eppclient.xml import encode
from eppclient.xml.codec import BaseCodec
from eppclient.xml.decode import WireResponse
from eppclient.xml.names import (
    ACCOUNT_NS,
    ACCOUNT_REQUEST_NS,
    CONTACT_EXT_NS,
    CONTACT_NS,
    DOMAIN_NS,
    EPP_NS,
    HOST_NS,
    KZ_LAW_EXT_NS,
    RGP_NS,
    SECDNS_NS,
    SRVLOC_NS,
)

__all__ = ["KZ_DECLARATIONS", "Codec"]

T = TypeVar("T")

KZ_DECLARATIONS: tuple[tuple[str | None, str], ...] = (
    (None, EPP_NS),
    ("srvloc", SRVLOC_NS),
    ("secDNS", SECDNS_NS),
    ("kz-law-ext", KZ_LAW_EXT_NS),
    ("domain", DOMAIN_NS),
    ("contact", CONTACT_NS),
    ("host", HOST_NS),
    ("contact-ext", CONTACT_EXT_NS),
    ("rgp", RGP_NS),
    ("account", ACCOUNT_REQUEST_NS),
    ("account-data", ACCOUNT_NS),
)
"""Root declarations of the registry JAXB binding, in the order the Java marshaller writes them."""

_NAMESPACE_ALIASES: Mapping[str, Sequence[str]] = {
    CONTACT_EXT_NS: wire.CONTACT_EXTENSION_ALIASES,
    KZ_LAW_EXT_NS: wire.KZ_LAW_EXTENSION_ALIASES,
    SRVLOC_NS: wire.SERVER_LOCATION_ALIASES,
    ACCOUNT_NS: wire.ACCOUNT_ALIASES,
}


class Codec(BaseCodec):
    """Java ``Codec``: the core codec plus the registry extensions."""

    # ------------------------------------------------------------------------------- hooks

    def contact_identifiers_ignore_case(self) -> bool:
        """The registry compares contact handles without regard to letter case."""
        return True

    def declared_prefixes(self) -> encode.Declarations:
        return KZ_DECLARATIONS

    def create_extension(self, command: ContactCreate) -> etree._Element | None:
        """contact-ext residence details of ``contact:create``; sent without advertisement."""
        if command.residence_details is None:
            return None
        return wire.contact_ext("create", command.residence_details)

    def profile_extensions(
        self,
        command: EppCommand[Any],
        extensions: Sequence[CommandExtension],
        greeting: EppGreeting,
    ) -> list[etree._Element]:
        """Residence details on contact:update; purpose and server location on domain:create;
        purpose, signatures and server location on domain:update.

        Each extension may appear once per command, except signatures.
        """
        if not extensions:
            return []
        purpose: RegistrationPurpose | None = None
        location: ServerLocation | None = None
        residence: ResidenceDetails | None = None
        signatures: list[DigitalSignature] = []
        for extension in extensions:
            if isinstance(extension, RegistrationPurpose):
                purpose = _single(purpose, extension, command)
            elif isinstance(extension, ServerLocation):
                location = _single(location, extension, command)
            elif isinstance(extension, ResidenceDetails):
                residence = _single(residence, extension, command)
            elif isinstance(extension, DigitalSignature):
                signatures.append(extension)
            else:
                raise UnsupportedCommandError(
                    f"Profile version {self.profile_version} cannot encode {type(extension).__name__}"
                )
        elements: list[etree._Element] = []
        if isinstance(command, ContactUpdate):
            if purpose is not None or location is not None or signatures:
                raise _wrong_command(command)
            if residence is not None:
                self.require_advertised(greeting, wire.CONTACT_EXTENSION_ALIASES, "contact-ext")
                elements.append(wire.contact_ext("update", residence))
        elif isinstance(command, DomainCreate):
            if residence is not None or signatures:
                raise _wrong_command(command)
            if purpose is not None:
                _kz_law(greeting, purpose, signatures=False)
                elements.append(wire.kz_law_create(purpose))
            if location is not None:
                elements.append(self._server_location(greeting, location, create=True))
        elif isinstance(command, DomainUpdate):
            if residence is not None:
                raise _wrong_command(command)
            if purpose is not None or signatures:
                _kz_law(greeting, purpose, signatures=bool(signatures))
                elements.append(wire.kz_law_update(purpose, signatures))
            if location is not None:
                elements.append(self._server_location(greeting, location, create=False))
        else:
            raise _wrong_command(command)
        return elements

    def marshal_custom(
        self, command: EppCommand[Any], target: etree._Element, greeting: EppGreeting
    ) -> bool:
        """Encodes ``account:info``, the only command the registry adds to the RFC set.

        It is sent even when the greeting does not list the account extension; the registry
        answer decides.
        """
        if not isinstance(command, AccountInfo):
            return False
        if command.profile.version != self.profile_version:
            raise ValueError(
                f"Command profile {command.profile.version} "
                f"does not match codec version {self.profile_version}"
            )
        info = etree.SubElement(target, encode.epp("info"))
        info.append(wire.account_info(command))
        return True

    def bind_value(self, element: etree._Element) -> object | None:
        return wire.bind(element)

    def read_custom(self, response: WireResponse, command: EppCommand[Any], code: int) -> object:
        """``account:infData`` of a successful ``account:info``."""
        if not isinstance(command, AccountInfo):
            return super().read_custom(response, command, code)
        return wire.account_result(self.required_data(response, wire.AccountInfoData, "InfoData"))

    def poll_data(self, response: WireResponse) -> object | None:
        """Registry notices (``domain:chgData``/``domain:delData``), then the standard ones.

        A malformed ``opDate`` is left out (``None``) rather than discarding the whole notice;
        the raw XML still carries it.
        """
        change = self.value(response.res_data, wire.DomainChangeData)
        if change is not None:
            return DomainChange(
                java_trim(self.text(change.name)),
                self.optional_instant(change.op_date),
                _statuses(change.added),
                _statuses(change.removed),
            )
        deletion = self.value(response.res_data, wire.DomainDeleteData)
        if deletion is not None:
            return DomainDeletion(
                java_trim(self.text(deletion.name)), self.optional_instant(deletion.op_date)
            )
        return super().poll_data(response)

    def residence_details(self, extension_values: Sequence[object]) -> ResidenceDetails | None:
        """contact-ext residence details of a ``contact:info`` reply."""
        for value in extension_values:
            if isinstance(value, wire.ContactExtInfoData) and value.residence is not None:
                residence = value.residence
                return ResidenceDetails(
                    residence.country,  # type: ignore[arg-type]
                    residence.external_id_type,  # type: ignore[arg-type]
                    residence.external_id_value,  # type: ignore[arg-type]
                )
        return None

    def legal_info(self, extension_values: Sequence[object]) -> DomainInfoResult.LegalInfo | None:
        """kz-law-ext registration purpose and signature hashes of a ``domain:info`` reply."""
        for value in extension_values:
            if isinstance(value, wire.LawInfoData):
                signatures = tuple(
                    DomainInfoResult.SignatureHash(
                        self.text(signature.action_type),
                        self.text(signature.signature_hash.doc_spec_alg),
                        self.text(signature.signature_hash.signer_role),
                        java_trim(self.text(signature.signature_hash.value)),
                    )
                    for signature in value.signatures or ()
                    if signature.signature_hash is not None
                )
                return DomainInfoResult.LegalInfo(
                    java_trim(self.text(value.registration_purpose)), signatures
                )
        return None

    def domain_info_extensions(self, extension_values: Sequence[object]) -> Sequence[object]:
        """srvloc server location as :class:`ServerLocation`; incomplete data is skipped and
        stays visible in the redacted XML."""
        result: list[object] = []
        for value in extension_values:
            if isinstance(value, wire.ServerLocationData):
                try:
                    result.append(
                        ServerLocation(value.street, value.city, value.sp)  # type: ignore[arg-type]
                    )
                except ValueError:
                    continue
        return result

    def namespace_aliases(self) -> Mapping[str, Sequence[str]]:
        """Each registry extension namespace and the URI forms found in the registry documents."""
        return _NAMESPACE_ALIASES

    # ----------------------------------------------------------------------------- helpers

    def _server_location(
        self, greeting: EppGreeting, location: ServerLocation, *, create: bool
    ) -> etree._Element:
        self.require_advertised(greeting, wire.SERVER_LOCATION_ALIASES, "srvloc-1.0")
        return wire.server_location(location, create)


def _kz_law(
    greeting: EppGreeting, purpose: RegistrationPurpose | None, *, signatures: bool
) -> None:
    """kz-law-ext 2.0 when advertised; otherwise 1.0, which carries only a short purpose."""
    if wire.advertises(greeting, wire.KZ_LAW_EXTENSION_2_ALIASES):
        return
    if not wire.advertises(greeting, wire.KZ_LAW_EXTENSION_1_ALIASES):
        raise UnsupportedCommandError("Server does not advertise the kz-law-ext extension")
    if signatures:
        raise UnsupportedCommandError(
            "Server advertises kz-law-ext 1.0 only; digital signatures need 2.0"
        )
    if purpose is not None and utf16_len(purpose.text) > 255:
        raise UnsupportedCommandError(
            "kz-law-ext 1.0 limits registration-purpose to 255 characters"
        )


def _statuses(source: Sequence[wire.StatusData] | None) -> tuple[Status, ...]:
    return tuple(
        Status("" if item.code is None else item.code, java_trim(item.text))
        for item in source or ()
    )


def _single(current: T | None, value: T, command: EppCommand[Any]) -> T:
    if current is not None:
        raise ValueError(f"Only one {type(value).__name__} is allowed in {command.operation}")
    return value


def _wrong_command(command: EppCommand[Any]) -> ValueError:
    return ValueError(f"This registry extension cannot be used with {command.operation}")
