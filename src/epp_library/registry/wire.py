"""XML of the KazNIC extensions (Java ``ContactExtensionWire``, ``KzLawExtensionWire``,
``ServerLocationWire``, ``AccountWire``, ``AccountInfoXml`` and ``RegistryPollWire``).

Outgoing elements are plain lxml elements in the canonical namespaces; the codec serializer gives
them the fixed prefixes and moves them to the alias URI the server advertises. Incoming elements
arrive already rewritten to the canonical namespaces and are bound to the small wire classes
below with JAXB semantics: a repeated single-valued element keeps the last occurrence, an absent
element or attribute is ``None``.

Each extension is accepted under every URI form found in the KazNIC documents; the first form the
server advertises is used on the wire (Java ``Kaznic2026Profile`` alias lists).
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation

from lxml import etree

from kaznic_epp._compat import is_blank, java_trim
from kaznic_epp.commands.values import ResidenceDetails
from kaznic_epp.errors import DecodeError
from kaznic_epp.kaznic.account import AccountInfo, AccountInfoResult, AccountItem, LockedDomain
from kaznic_epp.kaznic.extensions import RegistrationPurpose, ServerLocation
from kaznic_epp.kaznic.signature import DigitalSignature
from kaznic_epp.profile import EppGreeting
from kaznic_epp.xml import secure
from kaznic_epp.xml.decode import child_text, children, leaf_text
from kaznic_epp.xml.encode import add
from kaznic_epp.xml.names import (
    ACCOUNT_NS,
    ACCOUNT_REQUEST_NS,
    CONTACT_EXT_NS,
    DOMAIN_NS,
    KZ_LAW_EXT_NS,
    SRVLOC_NS,
)

__all__ = [
    "ACCOUNT_ALIASES",
    "CONTACT_EXTENSION_ALIASES",
    "KZ_LAW_EXTENSION_1_ALIASES",
    "KZ_LAW_EXTENSION_2_ALIASES",
    "KZ_LAW_EXTENSION_ALIASES",
    "SERVER_LOCATION_ALIASES",
    "AccountInfoData",
    "ContactExtInfoData",
    "DomainChangeData",
    "DomainDeleteData",
    "KzLawInfoData",
    "KzLawSignature",
    "KzLawSignatureHash",
    "LockedDomainData",
    "Residence",
    "ServerLocationData",
    "StatusData",
    "account_info",
    "account_result",
    "advertises",
    "bind",
    "contact_ext",
    "kz_law_create",
    "kz_law_update",
    "matching_extension",
    "server_location",
]

# ------------------------------------------------------------------------------ URI forms

CONTACT_EXTENSION_ALIASES: tuple[str, ...] = (
    CONTACT_EXT_NS,
    "http://www.nic.kz/contact-ext-1.0",
    "http://nic.kz/contact-ext-1.0",
    "urn:ietf:params:xml:ns:contact-ext-1.0",
)
"""URI forms of contact-ext-1.0 found in the KazNIC documents, canonical first."""

KZ_LAW_EXTENSION_2_ALIASES: tuple[str, ...] = (
    KZ_LAW_EXT_NS,
    "http://www.nic.kz/kz-law-ext-2.0",
    "http://nic.kz/kz-law-ext-2.0",
)
"""kz-law-ext 2.0 (registration purpose and digital signatures)."""

KZ_LAW_EXTENSION_1_ALIASES: tuple[str, ...] = (
    "urn:kaznic:params:xml:ns:kz-law-ext-1.0",
    "http://www.nic.kz/kz-law-ext-1.0",
    "http://nic.kz/kz-law-ext-1.0",
)
"""URI forms of kz-law-ext 1.0, which carries only the registration purpose."""

KZ_LAW_EXTENSION_ALIASES: tuple[str, ...] = KZ_LAW_EXTENSION_2_ALIASES + KZ_LAW_EXTENSION_1_ALIASES
"""All kz-law-ext URI forms in preference order: 2.0 before 1.0."""

SERVER_LOCATION_ALIASES: tuple[str, ...] = (
    SRVLOC_NS,
    "http://nic.kz/srvloc-1.0",
    "http://www.nic.kz/srvloc-1.0",
)
"""URI forms of srvloc-1.0, canonical first."""

ACCOUNT_ALIASES: tuple[str, ...] = (
    ACCOUNT_NS,
    "http://nic.kz/account-1.0",
    "http://www.nic.kz/account-1.0",
    ACCOUNT_REQUEST_NS,
)
"""URI forms of account-1.0, including the request namespace of the registry example."""


def matching_extension(greeting: EppGreeting, aliases: Sequence[str]) -> str | None:
    """The first URI form of an extension that the server advertises, or ``None``."""
    return next((uri for uri in aliases if uri in greeting.extension_uris), None)


def advertises(greeting: EppGreeting, aliases: Sequence[str]) -> bool:
    """True when the server advertises one of the URI forms of an extension."""
    return matching_extension(greeting, aliases) is not None


# --------------------------------------------------------------------------------- encode


def _residence(parent: etree._Element, source: ResidenceDetails) -> None:
    residence = add(
        parent, CONTACT_EXT_NS, "residenceDetails", attributes=[("country", source.country)]
    )
    add(residence, CONTACT_EXT_NS, "externalIdType", source.external_id_type)
    add(residence, CONTACT_EXT_NS, "externalIdValue", source.external_id_value)


def contact_ext(name: str, source: ResidenceDetails) -> etree._Element:
    """``contact-ext:create`` or ``contact-ext:update`` carrying residence details."""
    element = etree.Element(f"{{{CONTACT_EXT_NS}}}{name}")
    _residence(element, source)
    return element


def kz_law_create(purpose: RegistrationPurpose) -> etree._Element:
    """``kz-law-ext:create`` with the registration purpose."""
    element = etree.Element(f"{{{KZ_LAW_EXT_NS}}}create")
    add(element, KZ_LAW_EXT_NS, "registration-purpose", purpose.text)
    return element


def kz_law_update(
    purpose: RegistrationPurpose | None, signatures: Sequence[DigitalSignature]
) -> etree._Element:
    """``kz-law-ext:update``: optional purpose, then the digital signatures (propOrder)."""
    element = etree.Element(f"{{{KZ_LAW_EXT_NS}}}update")
    if purpose is not None:
        add(element, KZ_LAW_EXT_NS, "registration-purpose", purpose.text)
    if signatures:
        container = add(element, KZ_LAW_EXT_NS, "digitalSignatures")
        for signature in signatures:
            item = add(
                container,
                KZ_LAW_EXT_NS,
                "digitalSignature",
                attributes=[("actionType", signature.action_type.wire)],
            )
            add(
                item,
                KZ_LAW_EXT_NS,
                "signatureValue",
                signature.base64_cms,
                attributes=[
                    ("docSpecAlg", signature.doc_spec_algorithm.wire),
                    ("signerRole", signature.signer_role.wire),
                ],
            )
    return element


def server_location(location: ServerLocation, create: bool) -> etree._Element:
    """``srvloc:create`` or ``srvloc:update`` (street, city, sp)."""
    element = etree.Element(f"{{{SRVLOC_NS}}}{'create' if create else 'update'}")
    add(element, SRVLOC_NS, "street", location.street)
    add(element, SRVLOC_NS, "city", location.city)
    add(element, SRVLOC_NS, "sp", location.province)
    return element


def account_info(command: AccountInfo) -> etree._Element:
    """``account:info`` with an empty element per requested item, in schema order."""
    element = etree.Element(f"{{{ACCOUNT_REQUEST_NS}}}info")
    for item in AccountItem:
        if item in command.items:
            add(element, ACCOUNT_REQUEST_NS, item.element)
    return element


# --------------------------------------------------------------------------- bound values


@dataclass(slots=True)
class Residence:
    """``contact-ext:residenceDetails`` as bound."""

    country: str | None
    external_id_type: str | None
    external_id_value: str | None


@dataclass(slots=True)
class ContactExtInfoData:
    """``contact-ext:infData``."""

    residence: Residence | None


@dataclass(slots=True)
class KzLawSignatureHash:
    """``kz-law-ext:signatureHash`` (or ``signatureValue``): attributes and text."""

    doc_spec_alg: str | None
    signer_role: str | None
    value: str


@dataclass(slots=True)
class KzLawSignature:
    """``kz-law-ext:digitalSignature``."""

    action_type: str | None
    signature_value: KzLawSignatureHash | None
    signature_hash: KzLawSignatureHash | None


@dataclass(slots=True)
class KzLawInfoData:
    """``kz-law-ext:infData``; ``signatures`` is ``None`` without ``digitalSignatures``."""

    registration_purpose: str | None
    signatures: list[KzLawSignature] | None


@dataclass(slots=True)
class ServerLocationData:
    """``srvloc:infData``."""

    street: str | None
    city: str | None
    sp: str | None


@dataclass(slots=True)
class LockedDomainData:
    """``account:lockedDomain`` (values stay text until decoded)."""

    domain: str | None
    period: str | None
    amount: str | None


@dataclass(slots=True)
class AccountInfoData:
    """``account:infData`` (response namespace)."""

    balance: str | None
    credit_limit: str | None
    locked_amount: str | None
    locked_domains: list[LockedDomainData] | None


@dataclass(slots=True)
class StatusData:
    """``domain:status`` of a registry change notice."""

    code: str | None
    text: str


@dataclass(slots=True)
class DomainChangeData:
    """KazNIC ``domain:chgData`` poll payload; ``added``/``removed`` ``None`` when absent."""

    name: str | None
    op_date: str | None
    added: list[StatusData] | None = None
    removed: list[StatusData] | None = None


@dataclass(slots=True)
class DomainDeleteData:
    """KazNIC ``domain:delData`` poll payload."""

    name: str | None
    op_date: str | None


def _last(parent: etree._Element, namespace: str, name: str) -> etree._Element | None:
    found = children(parent, namespace, name)
    return found[-1] if found else None


def _signature_part(parent: etree._Element, name: str) -> KzLawSignatureHash | None:
    element = _last(parent, KZ_LAW_EXT_NS, name)
    if element is None:
        return None
    return KzLawSignatureHash(
        element.get("docSpecAlg"), element.get("signerRole"), leaf_text(element)
    )


def _kz_law_info(element: etree._Element) -> KzLawInfoData:
    signatures: list[KzLawSignature] | None = None
    container = _last(element, KZ_LAW_EXT_NS, "digitalSignatures")
    if container is not None:
        signatures = [
            KzLawSignature(
                item.get("actionType"),
                _signature_part(item, "signatureValue"),
                _signature_part(item, "signatureHash"),
            )
            for item in children(container, KZ_LAW_EXT_NS, "digitalSignature")
        ]
    return KzLawInfoData(child_text(element, KZ_LAW_EXT_NS, "registration-purpose"), signatures)


def _contact_ext_info(element: etree._Element) -> ContactExtInfoData:
    residence = _last(element, CONTACT_EXT_NS, "residenceDetails")
    if residence is None:
        return ContactExtInfoData(None)
    return ContactExtInfoData(
        Residence(
            residence.get("country"),
            child_text(residence, CONTACT_EXT_NS, "externalIdType"),
            child_text(residence, CONTACT_EXT_NS, "externalIdValue"),
        )
    )


def _account_info(element: etree._Element) -> AccountInfoData:
    locked: list[LockedDomainData] | None = None
    container = _last(element, ACCOUNT_NS, "lockedDomains")
    if container is not None:
        locked = [
            LockedDomainData(
                child_text(item, ACCOUNT_NS, "domain"),
                child_text(item, ACCOUNT_NS, "period"),
                child_text(item, ACCOUNT_NS, "amount"),
            )
            for item in children(container, ACCOUNT_NS, "lockedDomain")
        ]
    return AccountInfoData(
        child_text(element, ACCOUNT_NS, "balance"),
        child_text(element, ACCOUNT_NS, "creditLimit"),
        child_text(element, ACCOUNT_NS, "lockedAmount"),
        locked,
    )


def _statuses(parent: etree._Element | None, name: str) -> list[StatusData] | None:
    if parent is None:
        return None
    container = _last(parent, DOMAIN_NS, name)
    if container is None:
        return None
    return [
        StatusData(item.get("s"), leaf_text(item))
        for item in children(container, DOMAIN_NS, "status")
    ]


def _domain_change(element: etree._Element) -> DomainChangeData:
    operation = _last(element, DOMAIN_NS, "op")
    return DomainChangeData(
        child_text(element, DOMAIN_NS, "name"),
        child_text(element, DOMAIN_NS, "opDate"),
        _statuses(operation, "add"),
        _statuses(operation, "rem"),
    )


def bind(element: etree._Element) -> object | None:
    """Binds a KazNIC response element (canonical namespace); ``None`` for anything else."""
    namespace = secure.namespace_of(element)
    name = secure.local_name(element)
    if name == "infData":
        if namespace == CONTACT_EXT_NS:
            return _contact_ext_info(element)
        if namespace == KZ_LAW_EXT_NS:
            return _kz_law_info(element)
        if namespace == SRVLOC_NS:
            return ServerLocationData(
                child_text(element, SRVLOC_NS, "street"),
                child_text(element, SRVLOC_NS, "city"),
                child_text(element, SRVLOC_NS, "sp"),
            )
        if namespace == ACCOUNT_NS:
            return _account_info(element)
    elif namespace == DOMAIN_NS:
        if name == "chgData":
            return _domain_change(element)
        if name == "delData":
            return DomainDeleteData(
                child_text(element, DOMAIN_NS, "name"),
                child_text(element, DOMAIN_NS, "opDate"),
            )
    return None


# ------------------------------------------------------------------------- account values

# Java BigDecimal(String) syntax with ASCII digits: sign, digits with an optional point, exponent.
_DECIMAL = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")
_INTEGER = re.compile(r"[+-]?[0-9]+")


def _amount(value: str | None) -> Decimal | None:
    if value is None or is_blank(value):
        return None
    trimmed = java_trim(value)
    if _DECIMAL.fullmatch(trimmed) is None:
        raise DecodeError(f"Invalid account amount {value}")
    try:
        return Decimal(trimmed)
    except InvalidOperation as error:  # pragma: no cover - the pattern already rejects it
        raise DecodeError(f"Invalid account amount {value}") from error


def _period(value: str | None) -> int | None:
    if value is None or is_blank(value):
        return None
    trimmed = java_trim(value)
    number = int(trimmed) if _INTEGER.fullmatch(trimmed) else None
    if number is None or not -(2**31) <= number < 2**31:
        raise DecodeError(f"Invalid period {value}")
    return number


def account_result(data: AccountInfoData) -> AccountInfoResult:
    """Java ``AccountInfoXml.decode``; ``DecodeError`` for a malformed amount or period."""
    locked = tuple(
        LockedDomain(
            java_trim(item.domain or ""),
            _period(item.period),
            _amount(item.amount),
        )
        for item in data.locked_domains or ()
    )
    return AccountInfoResult(
        _amount(data.balance),
        _amount(data.credit_limit),
        _amount(data.locked_amount),
        locked,
    )
