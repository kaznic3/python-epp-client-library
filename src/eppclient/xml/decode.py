"""Incoming EPP XML: the bound wire model and the strict response decoders.

Java ``EppWire``/``ContactWire``/``DomainWire``/``HostWire``/``SecDnsWire``/``RgpWire`` (response
side), ``EppXmlBinding.unmarshal``, ``EppResponseValues``, ``ObjectResponseDecoder`` and
``CheckResponseDecoder``.

Binding follows JAXB: an element is matched by namespace and local name, unknown elements are
ignored, a repeated single-valued element keeps the last occurrence, an absent element or
attribute is ``None`` and an empty element is ``""``. Children of ``<resData>`` and
``<extension>`` with a known qualified name are bound to the wire classes below (a profile codec
can bind its own, see ``BaseCodec.bind_value``); the others stay lxml elements. A number that
JAXB cannot convert rejects the whole reply with ``DecodeError("Cannot parse EPP XML")``.

Every failure raises :class:`~eppclient.errors.DecodeError` with the Java message.
"""

from __future__ import annotations

import copy
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import TypeVar

from lxml import etree

from eppclient._compat import is_blank, java_trim, parse_instant
from eppclient.command.values import HostAddress, ResidenceDetails
from eppclient.errors import DecodeError
from eppclient.response import (
    Availability,
    CheckResult,
    ContactCreateResult,
    ContactInfoResult,
    DomainInfoResult,
    HostInfoResult,
    TransferResult,
)
from eppclient.results import EppExtendedError, EppMessageQueue, EppResult
from eppclient.xml import secure
from eppclient.xml.names import (
    CONTACT_NS,
    DOMAIN_NS,
    EPP_NS,
    HOST_NS,
    RGP_NS,
    SECDNS_NS,
)
from eppclient.xml.redact import redact, redact_element

__all__ = [
    "ContactAddress",
    "ContactCheckData",
    "ContactCheckItem",
    "ContactCreateData",
    "ContactInfoData",
    "ContactPanData",
    "ContactPostalInfo",
    "ContactTransferData",
    "DomainCheckData",
    "DomainCheckItem",
    "DomainCreateData",
    "DomainHostAttr",
    "DomainInfoData",
    "DomainNs",
    "DomainPanData",
    "DomainRenewData",
    "DomainTransferData",
    "HostCheckData",
    "HostCheckItem",
    "HostCreateData",
    "HostInfoData",
    "PanTransaction",
    "RgpInfoData",
    "RgpUpdateData",
    "SecDnsDs",
    "SecDnsInfoData",
    "SecDnsKey",
    "WireContainer",
    "WireMessageQueue",
    "WireResponse",
    "WireResult",
    "bind_known",
    "check_result",
    "child_int",
    "child_text",
    "child_texts",
    "children",
    "contact_create",
    "contact_info",
    "domain_info",
    "equals_ignore_case",
    "host_info",
    "instant",
    "jaxb_int",
    "leaf_text",
    "lenient_instant",
    "message_queue",
    "parse_response",
    "poll_object_xml",
    "required_data",
    "required_instant",
    "required_text",
    "results",
    "text",
    "transfer",
    "value",
    "verify_identifier",
]

T = TypeVar("T")

_PARSE_FAILED = "Cannot parse EPP XML"
_JAVA_SPACE = re.compile(r"[ \t\n\x0b\f\r]+")
_JAVA_SPACE_CHAR = re.compile(r"[ \t\n\x0b\f\r]")
_XML_WHITESPACE = frozenset(" \t\r\n")

# ----------------------------------------------------------------------------- binding helpers


def jaxb_int(raw: str) -> int:
    """JAXB ``DatatypeConverter.parseInt``: whitespace is skipped, signs are accepted anywhere,
    anything else fails; the result wraps to 32 bits. ``""`` gives 0, as in JAXB.

    Raises ``DecodeError("Cannot parse EPP XML")``.
    """
    sign = 1
    number = 0
    for char in raw:
        if char in _XML_WHITESPACE:
            continue
        if "0" <= char <= "9":
            number = number * 10 + (ord(char) - 48)
        elif char == "-":
            sign = -1
        elif char == "+":
            continue
        else:
            raise DecodeError(_PARSE_FAILED) from ValueError(f"Not a number: {raw}")
    return ((number * sign + 2**31) % 2**32) - 2**31


def leaf_text(element: etree._Element) -> str:
    """Character data of a leaf element as JAXB reads it (direct text only, never ``None``)."""
    parts = [element.text or ""]
    parts.extend(item.tail or "" for item in element)
    return "".join(parts)


def children(parent: etree._Element, namespace: str | None, name: str) -> list[etree._Element]:
    """Direct child elements with the given qualified name, in document order."""
    return secure.children(parent, namespace, name)


def _last(parent: etree._Element, namespace: str | None, name: str) -> etree._Element | None:
    found = secure.children(parent, namespace, name)
    return found[-1] if found else None


def child_text(parent: etree._Element, namespace: str | None, name: str) -> str | None:
    """JAXB ``String`` element: the last matching child's text, ``None`` when absent."""
    element = _last(parent, namespace, name)
    return None if element is None else leaf_text(element)


def child_texts(parent: etree._Element, namespace: str | None, name: str) -> list[str]:
    """JAXB ``List<String>`` element: texts of every matching child."""
    return [leaf_text(item) for item in secure.children(parent, namespace, name)]


def child_int(parent: etree._Element, namespace: str | None, name: str) -> int | None:
    """JAXB ``Integer`` element: ``None`` when absent, ``DecodeError`` when not a number."""
    raw = child_text(parent, namespace, name)
    return None if raw is None else jaxb_int(raw)


def _attribute_int(element: etree._Element, name: str) -> int | None:
    raw = element.get(name)
    return None if raw is None else jaxb_int(raw)


# ------------------------------------------------------------------------------- wire model


@dataclass(slots=True)
class WireContainer:
    """``<resData>`` or ``<extension>``: bound wire values or lxml elements in XML order."""

    values: list[object] = field(default_factory=list)


@dataclass(slots=True)
class WireResult:
    """One ``<result>``: ``code`` (0 when absent), ``msg`` and the other child elements."""

    code: int
    msg: str | None
    element: etree._Element

    @property
    def unknown(self) -> list[etree._Element]:
        """Children other than ``<msg>`` (``value``, ``extValue``, ...)."""
        return [
            item
            for item in self.element
            if isinstance(item.tag, str)
            and not (secure.namespace_of(item) == EPP_NS and secure.local_name(item) == "msg")
        ]


@dataclass(slots=True)
class WireMessageQueue:
    """``<msgQ>`` as bound: ``count`` may be ``None``; dates stay text."""

    count: int | None
    id: str | None
    q_date: str | None
    msg: str | None


@dataclass(slots=True)
class WireResponse:
    """``<response>`` after alias rewriting; ``element`` is the rewritten lxml element."""

    result: list[WireResult]
    msg_q: WireMessageQueue | None
    res_data: WireContainer | None
    extension: WireContainer | None
    element: etree._Element


@dataclass(slots=True)
class ContactCheckItem:
    """``contact:cd``; ``id`` is ``None`` when the element is absent."""

    id: str | None
    available: str | None
    reason: str | None


@dataclass(slots=True)
class ContactCheckData:
    """``contact:chkData``."""

    items: list[ContactCheckItem]


@dataclass(slots=True)
class ContactCreateData:
    """``contact:creData``."""

    id: str | None
    created_at: str | None


@dataclass(slots=True)
class ContactAddress:
    """``contact:addr`` of an info response."""

    streets: list[str]
    city: str | None
    province: str | None
    postal_code: str | None
    country: str | None


@dataclass(slots=True)
class ContactPostalInfo:
    """``contact:postalInfo`` of an info response; ``address`` is ``None`` when absent."""

    type: str | None
    name: str | None
    organization: str | None
    address: ContactAddress | None


@dataclass(slots=True)
class ContactInfoData:
    """``contact:infData``; ``voice``/``fax`` are the numbers (``None`` when absent)."""

    id: str | None
    roid: str | None
    postal: list[ContactPostalInfo]
    voice: str | None
    fax: str | None
    email: str | None
    statuses: list[str | None]
    sponsoring_client_id: str | None
    created_at: str | None
    updated_at: str | None
    element: etree._Element


@dataclass(slots=True)
class ContactTransferData:
    """``contact:trnData``."""

    id: str | None
    status: str | None
    requested_by: str | None
    requested_at: str | None
    acted_by: str | None
    action_due_at: str | None


@dataclass(slots=True)
class PanTransaction:
    """``paTRID`` with EPP-namespace ``clTRID`` and ``svTRID``."""

    cl_trid: str | None
    sv_trid: str | None


@dataclass(slots=True)
class ContactPanData:
    """``contact:panData``; ``id``/``result`` are ``None`` when ``contact:id`` is absent."""

    id: str | None
    result: str | None
    present: bool
    transaction: PanTransaction | None
    date: str | None


@dataclass(slots=True)
class DomainCheckItem:
    """``domain:cd``; ``name`` is ``None`` when the element is absent."""

    name: str | None
    available: str | None
    reason: str | None


@dataclass(slots=True)
class DomainCheckData:
    """``domain:chkData``."""

    items: list[DomainCheckItem]


@dataclass(slots=True)
class DomainHostAttr:
    """``domain:hostAttr``: name and ``(value, ip)`` addresses."""

    host_name: str | None
    addresses: list[tuple[str | None, str | None]]


@dataclass(slots=True)
class DomainNs:
    """``domain:ns``."""

    host_objects: list[str]
    host_attributes: list[DomainHostAttr]

    def host_names(self) -> list[str]:
        """Host objects then host attribute names, blanks dropped, Java-trimmed."""
        names: list[str | None] = [*self.host_objects]
        names.extend(item.host_name for item in self.host_attributes)
        return [java_trim(name) for name in names if name is not None and not is_blank(name)]


@dataclass(slots=True)
class DomainInfoData:
    """``domain:infData``."""

    name: str | None
    roid: str | None
    statuses: list[str | None]
    registrant: str | None
    contacts: list[tuple[str | None, str]]
    ns: DomainNs | None
    hosts: list[str]
    sponsoring_client_id: str | None
    created_at: str | None
    updated_at: str | None
    expires_at: str | None
    element: etree._Element


@dataclass(slots=True)
class DomainCreateData:
    """``domain:creData``."""

    name: str | None
    created_at: str | None
    expires_at: str | None


@dataclass(slots=True)
class DomainRenewData:
    """``domain:renData``."""

    name: str | None
    expires_at: str | None


@dataclass(slots=True)
class DomainTransferData:
    """``domain:trnData``."""

    name: str | None
    status: str | None
    requested_by: str | None
    requested_at: str | None
    acted_by: str | None
    action_due_at: str | None
    expires_at: str | None


@dataclass(slots=True)
class DomainPanData:
    """``domain:panData``; ``present`` is false when ``domain:name`` is absent."""

    name: str | None
    result: str | None
    present: bool
    transaction: PanTransaction | None
    date: str | None


@dataclass(slots=True)
class HostCheckItem:
    """``host:cd``."""

    name: str | None
    available: str | None
    reason: str | None


@dataclass(slots=True)
class HostCheckData:
    """``host:chkData``."""

    items: list[HostCheckItem]


@dataclass(slots=True)
class HostInfoData:
    """``host:infData``; addresses are ``(value, ip)`` with ``ip`` defaulting to ``v4``."""

    name: str | None
    roid: str | None
    statuses: list[str | None]
    addresses: list[tuple[str | None, str]]
    sponsoring_client: str | None
    created_at: str | None
    updated_at: str | None


@dataclass(slots=True)
class HostCreateData:
    """``host:creData``."""

    name: str | None
    created_at: str | None


@dataclass(slots=True)
class SecDnsKey:
    """``secDNS:keyData`` as bound (unvalidated)."""

    flags: int | None
    protocol: int | None
    alg: int | None
    pub_key: str | None


@dataclass(slots=True)
class SecDnsDs:
    """``secDNS:dsData`` as bound (unvalidated)."""

    key_tag: int | None
    alg: int | None
    digest_type: int | None
    digest: str | None
    key_data: SecDnsKey | None


@dataclass(slots=True)
class SecDnsInfoData:
    """``secDNS:infData``."""

    max_sig_life: int | None
    ds_data: list[SecDnsDs]
    key_data: list[SecDnsKey]


@dataclass(slots=True)
class RgpInfoData:
    """``rgp:infData`` status codes (``s`` attributes, ``None`` when absent)."""

    statuses: list[str | None]


@dataclass(slots=True)
class RgpUpdateData:
    """``rgp:upData`` status codes."""

    statuses: list[str | None]


# ----------------------------------------------------------------------------------- binders


def _contact_check(element: etree._Element) -> ContactCheckData:
    items = []
    for item in children(element, CONTACT_NS, "cd"):
        ident = _last(item, CONTACT_NS, "id")
        items.append(
            ContactCheckItem(
                None if ident is None else leaf_text(ident),
                None if ident is None else ident.get("avail"),
                child_text(item, CONTACT_NS, "reason"),
            )
        )
    return ContactCheckData(items)


def _contact_postal(element: etree._Element) -> ContactPostalInfo:
    address = _last(element, CONTACT_NS, "addr")
    return ContactPostalInfo(
        element.get("type"),
        child_text(element, CONTACT_NS, "name"),
        child_text(element, CONTACT_NS, "org"),
        None
        if address is None
        else ContactAddress(
            child_texts(address, CONTACT_NS, "street"),
            child_text(address, CONTACT_NS, "city"),
            child_text(address, CONTACT_NS, "sp"),
            child_text(address, CONTACT_NS, "pc"),
            child_text(address, CONTACT_NS, "cc"),
        ),
    )


def _contact_info(element: etree._Element) -> ContactInfoData:
    return ContactInfoData(
        child_text(element, CONTACT_NS, "id"),
        child_text(element, CONTACT_NS, "roid"),
        [_contact_postal(item) for item in children(element, CONTACT_NS, "postalInfo")],
        child_text(element, CONTACT_NS, "voice"),
        child_text(element, CONTACT_NS, "fax"),
        child_text(element, CONTACT_NS, "email"),
        [item.get("s") for item in children(element, CONTACT_NS, "status")],
        child_text(element, CONTACT_NS, "clID"),
        child_text(element, CONTACT_NS, "crDate"),
        child_text(element, CONTACT_NS, "upDate"),
        element,
    )


def _transaction(parent: etree._Element, namespace: str) -> PanTransaction | None:
    element = _last(parent, namespace, "paTRID")
    if element is None:
        return None
    return PanTransaction(
        child_text(element, EPP_NS, "clTRID"), child_text(element, EPP_NS, "svTRID")
    )


def _contact_pan(element: etree._Element) -> ContactPanData:
    ident = _last(element, CONTACT_NS, "id")
    return ContactPanData(
        None if ident is None else leaf_text(ident),
        None if ident is None else ident.get("paResult"),
        ident is not None,
        _transaction(element, CONTACT_NS),
        child_text(element, CONTACT_NS, "paDate"),
    )


def _contact_transfer(element: etree._Element) -> ContactTransferData:
    return ContactTransferData(
        *(
            child_text(element, CONTACT_NS, name)
            for name in ("id", "trStatus", "reID", "reDate", "acID", "acDate")
        )
    )


def _domain_check(element: etree._Element) -> DomainCheckData:
    items = []
    for item in children(element, DOMAIN_NS, "cd"):
        name = _last(item, DOMAIN_NS, "name")
        items.append(
            DomainCheckItem(
                None if name is None else leaf_text(name),
                None if name is None else name.get("avail"),
                child_text(item, DOMAIN_NS, "reason"),
            )
        )
    return DomainCheckData(items)


def _domain_ns(element: etree._Element | None) -> DomainNs | None:
    if element is None:
        return None
    attributes = [
        DomainHostAttr(
            child_text(item, DOMAIN_NS, "hostName"),
            [
                (leaf_text(address), address.get("ip"))
                for address in children(item, DOMAIN_NS, "hostAddr")
            ],
        )
        for item in children(element, DOMAIN_NS, "hostAttr")
    ]
    return DomainNs(child_texts(element, DOMAIN_NS, "hostObj"), attributes)


def _domain_info(element: etree._Element) -> DomainInfoData:
    return DomainInfoData(
        child_text(element, DOMAIN_NS, "name"),
        child_text(element, DOMAIN_NS, "roid"),
        [item.get("s") for item in children(element, DOMAIN_NS, "status")],
        child_text(element, DOMAIN_NS, "registrant"),
        [(item.get("type"), leaf_text(item)) for item in children(element, DOMAIN_NS, "contact")],
        _domain_ns(_last(element, DOMAIN_NS, "ns")),
        child_texts(element, DOMAIN_NS, "host"),
        child_text(element, DOMAIN_NS, "clID"),
        child_text(element, DOMAIN_NS, "crDate"),
        child_text(element, DOMAIN_NS, "upDate"),
        child_text(element, DOMAIN_NS, "exDate"),
        element,
    )


def _domain_pan(element: etree._Element) -> DomainPanData:
    name = _last(element, DOMAIN_NS, "name")
    return DomainPanData(
        None if name is None else leaf_text(name),
        None if name is None else name.get("paResult"),
        name is not None,
        _transaction(element, DOMAIN_NS),
        child_text(element, DOMAIN_NS, "paDate"),
    )


def _domain_transfer(element: etree._Element) -> DomainTransferData:
    return DomainTransferData(
        *(
            child_text(element, DOMAIN_NS, name)
            for name in ("name", "trStatus", "reID", "reDate", "acID", "acDate", "exDate")
        )
    )


def _host_check(element: etree._Element) -> HostCheckData:
    items = []
    for item in children(element, HOST_NS, "cd"):
        name = _last(item, HOST_NS, "name")
        items.append(
            HostCheckItem(
                None if name is None else leaf_text(name),
                None if name is None else name.get("avail"),
                child_text(item, HOST_NS, "reason"),
            )
        )
    return HostCheckData(items)


def _host_info(element: etree._Element) -> HostInfoData:
    return HostInfoData(
        child_text(element, HOST_NS, "name"),
        child_text(element, HOST_NS, "roid"),
        [item.get("s") for item in children(element, HOST_NS, "status")],
        [(leaf_text(item), item.get("ip", "v4")) for item in children(element, HOST_NS, "addr")],
        child_text(element, HOST_NS, "clID"),
        child_text(element, HOST_NS, "crDate"),
        child_text(element, HOST_NS, "upDate"),
    )


def _secdns_key(element: etree._Element) -> SecDnsKey:
    return SecDnsKey(
        child_int(element, SECDNS_NS, "flags"),
        child_int(element, SECDNS_NS, "protocol"),
        child_int(element, SECDNS_NS, "alg"),
        child_text(element, SECDNS_NS, "pubKey"),
    )


def _secdns_ds(element: etree._Element) -> SecDnsDs:
    key = _last(element, SECDNS_NS, "keyData")
    return SecDnsDs(
        child_int(element, SECDNS_NS, "keyTag"),
        child_int(element, SECDNS_NS, "alg"),
        child_int(element, SECDNS_NS, "digestType"),
        child_text(element, SECDNS_NS, "digest"),
        None if key is None else _secdns_key(key),
    )


def _secdns_info(element: etree._Element) -> SecDnsInfoData:
    return SecDnsInfoData(
        child_int(element, SECDNS_NS, "maxSigLife"),
        [_secdns_ds(item) for item in children(element, SECDNS_NS, "dsData")],
        [_secdns_key(item) for item in children(element, SECDNS_NS, "keyData")],
    )


def _secdns_numbers(element: etree._Element) -> etree._Element:
    """secDNS create/update are request types; binding only checks their numbers."""
    for item in element.iter(f"{{{SECDNS_NS}}}*"):
        if secure.local_name(item) in (
            "maxSigLife",
            "keyTag",
            "alg",
            "digestType",
            "flags",
            "protocol",
        ):
            jaxb_int(leaf_text(item))
    return element


_BINDERS: Mapping[tuple[str, str], Callable[[etree._Element], object]] = {
    (CONTACT_NS, "chkData"): _contact_check,
    (CONTACT_NS, "creData"): lambda e: ContactCreateData(
        child_text(e, CONTACT_NS, "id"), child_text(e, CONTACT_NS, "crDate")
    ),
    (CONTACT_NS, "infData"): _contact_info,
    (CONTACT_NS, "trnData"): _contact_transfer,
    (CONTACT_NS, "panData"): _contact_pan,
    (DOMAIN_NS, "chkData"): _domain_check,
    (DOMAIN_NS, "infData"): _domain_info,
    (DOMAIN_NS, "creData"): lambda e: DomainCreateData(
        child_text(e, DOMAIN_NS, "name"),
        child_text(e, DOMAIN_NS, "crDate"),
        child_text(e, DOMAIN_NS, "exDate"),
    ),
    (DOMAIN_NS, "renData"): lambda e: DomainRenewData(
        child_text(e, DOMAIN_NS, "name"), child_text(e, DOMAIN_NS, "exDate")
    ),
    (DOMAIN_NS, "trnData"): _domain_transfer,
    (DOMAIN_NS, "panData"): _domain_pan,
    (HOST_NS, "chkData"): _host_check,
    (HOST_NS, "infData"): _host_info,
    (HOST_NS, "creData"): lambda e: HostCreateData(
        child_text(e, HOST_NS, "name"), child_text(e, HOST_NS, "crDate")
    ),
    (SECDNS_NS, "infData"): _secdns_info,
    (SECDNS_NS, "create"): _secdns_numbers,
    (SECDNS_NS, "update"): _secdns_numbers,
    (RGP_NS, "infData"): lambda e: RgpInfoData(
        [item.get("s") for item in children(e, RGP_NS, "rgpStatus")]
    ),
    (RGP_NS, "upData"): lambda e: RgpUpdateData(
        [item.get("s") for item in children(e, RGP_NS, "rgpStatus")]
    ),
}


def bind_known(element: etree._Element) -> object | None:
    """Wire value of a core type, ``None`` when the qualified name is not bound by the core."""
    namespace = secure.namespace_of(element)
    name = secure.local_name(element)
    if namespace is None or name is None:
        return None
    binder = _BINDERS.get((namespace, name))
    if binder is None:
        return None
    bound = binder(element)
    return None if bound is element else bound


def _container(
    element: etree._Element | None, bind: Callable[[etree._Element], object | None]
) -> WireContainer | None:
    if element is None:
        return None
    values: list[object] = []
    for item in element:
        if not isinstance(item.tag, str):
            continue
        bound = bind_known(item)
        if bound is None:
            bound = bind(item)
        values.append(item if bound is None else bound)
    return WireContainer(values)


# ----------------------------------------------------------------------------------- envelope


def parse_response(
    xml: str,
    aliases: Mapping[str, str],
    bind: Callable[[etree._Element], object | None] = lambda element: None,
) -> WireResponse:
    """Parses and binds a response (Java ``EppXmlBinding.unmarshal`` plus ``response``).

    ``aliases`` maps alias namespaces to canonical ones; ``bind`` binds profile types.
    """
    try:
        root = secure.parse(xml)
    except ValueError as error:
        raise DecodeError(_PARSE_FAILED) from error
    if secure.namespace_of(root) != EPP_NS or secure.local_name(root) != "epp":
        raise DecodeError("XML is not an EPP envelope")
    if aliases:
        root = secure.rewrite_namespaces(root, aliases)
    response = _last(root, EPP_NS, "response")
    if response is None:
        raise DecodeError("XML is not an EPP response")
    try:
        wire_results = []
        for item in children(response, EPP_NS, "result"):
            code = _attribute_int(item, "code")
            wire_results.append(
                WireResult(0 if code is None else code, child_text(item, EPP_NS, "msg"), item)
            )
        queue = _last(response, EPP_NS, "msgQ")
        msg_q = None
        if queue is not None:
            msg_q = WireMessageQueue(
                _attribute_int(queue, "count"),
                queue.get("id"),
                child_text(queue, EPP_NS, "qDate"),
                child_text(queue, EPP_NS, "msg"),
            )
        res_data = _container(_last(response, EPP_NS, "resData"), bind)
        extension = _container(_last(response, EPP_NS, "extension"), bind)
    except DecodeError as error:
        if str(error) == _PARSE_FAILED:
            raise
        raise DecodeError(_PARSE_FAILED) from error
    except Exception as error:
        raise DecodeError(_PARSE_FAILED) from error
    return WireResponse(wire_results, msg_q, res_data, extension, response)


# ---------------------------------------------------------------------------- shared values


def results(response: WireResponse) -> list[EppResult]:
    """Every result in wire order (Java ``EppResponseValues.results``)."""
    if not response.result:
        raise DecodeError("EPP response has no result code")
    decoded: list[EppResult] = []
    for item in response.result:
        if item.code < 1000 or item.code >= 3000:
            raise DecodeError("Invalid EPP result code")
        decoded.append(EppResult(item.code, item.msg or "", tuple(_extended_errors(item))))
    if len(decoded) > 1 and any(result.success for result in decoded):
        raise DecodeError("A successful EPP response must have one result")
    return decoded


def _extended_errors(result: WireResult) -> list[EppExtendedError]:
    """RFC 5730 ``<value>`` and ``<extValue>`` (standard wrapper and the .KZ registry bare form)."""
    errors: list[EppExtendedError] = []
    for child in result.unknown:
        if secure.namespace_of(child) != EPP_NS:
            continue
        name = secure.local_name(child)
        if name == "value":
            errors.append(_extended_error(_first_element(child, None), ""))
        elif name == "extValue":
            wrapper = _first_element(child, "value")
            reason = _first_element(child, "reason")
            offending = (
                _first_element(wrapper, None)
                if wrapper is not None
                else _first_element(child, None, ("reason",))
            )
            errors.append(_extended_error(offending, "" if reason is None else _normalized(reason)))
    return errors


def _extended_error(offending: etree._Element | None, reason: str) -> EppExtendedError:
    if offending is None:
        return EppExtendedError("", "", reason)
    clone = copy.deepcopy(offending)
    redact_element(clone)
    local = secure.local_name(clone) or ""
    name = local if clone.prefix is None else f"{clone.prefix}:{local}"
    return EppExtendedError(name, _normalized(clone), reason)


def _first_element(
    parent: etree._Element, epp_name: str | None, excluded: Sequence[str] = ()
) -> etree._Element | None:
    for node in parent:
        if not isinstance(node.tag, str):
            continue
        is_epp = secure.namespace_of(node) == EPP_NS
        if epp_name is not None:
            if is_epp and secure.local_name(node) == epp_name:
                return node
        elif not is_epp or secure.local_name(node) not in excluded:
            return node
    return None


def _normalized(node: etree._Element) -> str:
    return java_trim(_JAVA_SPACE.sub(" ", secure.text_content(node)))


def value(container: WireContainer | None, kind: type[T]) -> T | None:
    """First value of a type in ``resData``/``extension`` (Java ``EppResponseValues.value``)."""
    if container is None:
        return None
    for item in container.values:
        if isinstance(item, kind):
            return item
    return None


def instant(raw: str | None) -> datetime | None:
    """Optional EPP timestamp; ``DecodeError("Invalid EPP timestamp ...")`` when malformed."""
    if raw is None or is_blank(raw):
        return None
    try:
        return parse_instant(java_trim(raw))
    except ValueError as error:
        raise DecodeError(f"Invalid EPP timestamp {raw}") from error


def lenient_instant(raw: str | None) -> datetime | None:
    """Informative timestamp: ``None`` when blank or malformed."""
    try:
        return instant(raw)
    except DecodeError:
        return None


def message_queue(response: WireResponse) -> EppMessageQueue | None:
    """Queue state of any response; tolerant (Java ``EppResponseValues.messageQueue``)."""
    queue = response.msg_q
    if queue is None:
        return None
    return EppMessageQueue(
        0 if queue.count is None else queue.count,
        queue.id or "",
        lenient_instant(queue.q_date),
        queue.msg or "",
    )


def text(raw: str | None) -> str:
    """``None`` -> ``""``."""
    return "" if raw is None else raw


def required_data(response: WireResponse, kind: type[T], java_name: str | None = None) -> T:
    """Typed ``resData`` value; ``DecodeError("Successful response has no <name>")``."""
    data = value(response.res_data, kind)
    if data is None:
        name = java_name or kind.__name__
        raise DecodeError(f"Successful response has no {name}")
    return data


def required_text(raw: str | None, name: str) -> str:
    """Non-blank text, Java-trimmed; ``DecodeError("Response missing <name>")``."""
    if raw is None or is_blank(raw):
        raise DecodeError(f"Response missing {name}")
    return java_trim(raw)


def required_instant(raw: str | None, name: str) -> datetime:
    """Required timestamp (``Response missing`` / ``Invalid EPP timestamp``)."""
    parsed = instant(required_text(raw, name))
    assert parsed is not None
    return parsed


def equals_ignore_case(first: str, second: str) -> bool:
    """``String.equalsIgnoreCase``: per UTF-16 unit, upper-case then lower-case comparison."""
    left = first.encode("utf-16-le", "surrogatepass")
    right = second.encode("utf-16-le", "surrogatepass")
    if len(left) != len(right):
        return False
    # Unit by unit, so a surrogate pair is never compared with two BMP characters as one code point.
    a = _utf16_units(left)
    b = _utf16_units(right)
    for x, y in zip(a, b, strict=True):
        if x == y:
            continue
        upper_x, upper_y = _char_upper(x), _char_upper(y)
        if upper_x == upper_y or _char_lower(upper_x) == _char_lower(upper_y):
            continue
        return False
    return True


def _utf16_units(encoded: bytes) -> list[str]:
    """Each UTF-16 code unit as a one-character string (lone surrogates kept as they are)."""
    return [
        encoded[index : index + 2].decode("utf-16-le", "surrogatepass")
        for index in range(0, len(encoded), 2)
    ]


def _char_upper(char: str) -> str:
    upper = char.upper()
    return upper if len(upper) == 1 else char


def _char_lower(char: str) -> str:
    lower = char.lower()
    return lower if len(lower) == 1 else char


def verify_identifier(expected: str, actual: str | None, ignore_case: bool) -> None:
    """Response identifier must match the request (Java ``verifyIdentifier``)."""
    received = required_text(actual, "object identifier")
    matches = equals_ignore_case(expected, received) if ignore_case else expected == received
    if not matches:
        raise DecodeError(f"Response identifier {received} does not match request {expected}")


def poll_object_xml(xml: str) -> str:
    """Redacted XML of the first element inside the first EPP ``<resData>``; ``""`` if none."""
    root = secure.parse(xml)
    container = next(root.iter(f"{{{EPP_NS}}}resData"), None)
    if container is None:
        return ""
    found = _first_element(container, None)
    if found is None:
        return ""
    clone = copy.deepcopy(found)
    clone.tail = None
    return redact(secure.serialize_compact(clone))


# -------------------------------------------------------------------------- object decoders


def check_result(
    items: Sequence[tuple[str | None, str | None, str | None]],
    requested: Sequence[str],
    ignore_case: bool,
    missing: str,
    name: str,
) -> CheckResult:
    """Java ``CheckResponseDecoder``: ``items`` are ``(id, avail, reason)`` in wire order."""
    availability: list[Availability] = []
    for ident, available, reason in items:
        if ident is None:
            raise DecodeError(missing)
        availability.append(
            Availability(required_text(ident, name), _availability(available), text(reason))
        )
    expected = {_check_key(item, ignore_case) for item in requested}
    received: set[str] = set()
    for entry in availability:
        key = _check_key(entry.id, ignore_case)
        if key not in expected or key in received:
            raise DecodeError(f"Unexpected or duplicate check identifier: {entry.id}")
        received.add(key)
    if received != expected:
        raise DecodeError("Check response is missing requested identifiers")
    return CheckResult(tuple(availability))


def _check_key(raw: str, ignore_case: bool) -> str:
    return raw.lower() if ignore_case else raw


def _availability(raw: str | None) -> bool:
    flag = java_trim(text(raw))
    if flag in ("1", "true"):
        return True
    if flag in ("0", "false"):
        return False
    raise DecodeError("Missing or invalid avail attribute")


def contact_create(response: WireResponse) -> ContactCreateResult:
    """``contact:creData``; the identifier is checked by the caller."""
    created = value(response.res_data, ContactCreateData)
    if created is None:
        raise DecodeError("Successful contact:create response has no contact:creData")
    return ContactCreateResult(
        text(created.id),
        required_instant(created.created_at, "crDate"),
    )


def _extension_values(response: WireResponse) -> list[object]:
    return [] if response.extension is None else list(response.extension.values)


def _codes(statuses: Sequence[str | None]) -> tuple[str, ...]:
    return tuple(code for code in (text(item) for item in statuses) if code)


def contact_info(
    response: WireResponse,
    residence: Callable[[list[object]], ResidenceDetails | None],
) -> ContactInfoResult:
    """``contact:infData`` with the ``int`` postal info (or the first one)."""
    info = value(response.res_data, ContactInfoData)
    if info is None:
        raise DecodeError("Successful contact:info response has no contact:infData")
    postal = next((item for item in info.postal if item.type == "int"), None)
    if postal is None and info.postal:
        postal = info.postal[0]
    address = None if postal is None else postal.address
    return ContactInfoResult(
        text(info.id),
        text(info.roid),
        "" if postal is None else text(postal.name),
        "" if postal is None else text(postal.organization),
        () if address is None else tuple(address.streets),
        "" if address is None else text(address.city),
        "" if address is None else text(address.province),
        "" if address is None else text(address.postal_code),
        "" if address is None else text(address.country),
        text(info.voice),
        text(info.fax),
        text(info.email),
        residence(_extension_values(response)),
        _codes(info.statuses),
        text(info.sponsoring_client_id),
    )


def domain_info(
    response: WireResponse,
    legal: Callable[[list[object]], DomainInfoResult.LegalInfo | None],
    profile_data: Callable[[list[object]], Sequence[object]],
) -> DomainInfoResult:
    """``domain:infData`` with secDNS and RGP info and the profile hooks."""
    info = value(response.res_data, DomainInfoData)
    if info is None:
        raise DecodeError("Successful domain:info response has no domain:infData")
    extensions = _extension_values(response)
    rgp = value(response.extension, RgpInfoData)
    return DomainInfoResult(
        text(info.name),
        text(info.roid),
        _codes(info.statuses),
        text(info.registrant),
        tuple(DomainInfoResult.Contact(text(kind), text(ident)) for kind, ident in info.contacts),
        () if info.ns is None else tuple(info.ns.host_names()),
        tuple(info.hosts),
        text(info.sponsoring_client_id),
        instant(info.created_at),
        instant(info.updated_at),
        instant(info.expires_at),
        legal(extensions),
        java_trim(text(info.created_at)),
        _secdns_info_result(value(response.extension, SecDnsInfoData)),
        () if rgp is None else _codes(rgp.statuses),
        tuple(profile_data(extensions)),
        ()
        if info.ns is None
        else tuple(
            DomainInfoResult.NameServerAttribute(
                text(attribute.host_name),
                tuple(
                    DomainInfoResult.Address(text(address), "v4" if ip is None else ip)
                    for address, ip in attribute.addresses
                ),
            )
            for attribute in info.ns.host_attributes
        ),
    )


def _secdns_key_result(key: SecDnsKey) -> DomainInfoResult.Key:
    return DomainInfoResult.Key(
        key.flags, key.protocol, key.alg, _JAVA_SPACE_CHAR.sub("", text(key.pub_key))
    )


def _secdns_info_result(data: SecDnsInfoData | None) -> DomainInfoResult.SecDnsInfo | None:
    if data is None:
        return None
    return DomainInfoResult.SecDnsInfo(
        data.max_sig_life,
        tuple(
            DomainInfoResult.Ds(
                ds.key_tag,
                ds.alg,
                ds.digest_type,
                java_trim(text(ds.digest)),
                None if ds.key_data is None else _secdns_key_result(ds.key_data),
            )
            for ds in data.ds_data
        ),
        tuple(_secdns_key_result(key) for key in data.key_data),
    )


def host_info(response: WireResponse, name: str) -> HostInfoResult:
    """``host:infData``; the name must match the request ignoring case."""
    data = required_data(response, HostInfoData, "InfoData")
    verify_identifier(name, data.name, True)
    addresses = tuple(
        HostAddress(required_text(address, "host address"), ip) for address, ip in data.addresses
    )
    return HostInfoResult(
        data.name or "",
        text(data.roid),
        tuple(text(status) for status in data.statuses),
        addresses,
        text(data.sponsoring_client),
        instant(data.created_at),
        instant(data.updated_at),
    )


def transfer(data: DomainTransferData | ContactTransferData) -> TransferResult:
    """``trnData`` of a domain (with ``exDate``) or a contact (without)."""
    if isinstance(data, DomainTransferData):
        return TransferResult(
            text(data.name),
            text(data.status),
            text(data.requested_by),
            instant(data.requested_at),
            text(data.acted_by),
            instant(data.action_due_at),
            instant(data.expires_at),
        )
    return TransferResult(
        text(data.id),
        text(data.status),
        text(data.requested_by),
        instant(data.requested_at),
        text(data.acted_by),
        instant(data.action_due_at),
        None,
    )
