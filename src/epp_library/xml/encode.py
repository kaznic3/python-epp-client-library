"""Outgoing EPP XML: standard command elements and the JAXB-compatible serializer.

Java ``StandardCommandXml`` plus the output rules of the JAXB marshaller (``EppXmlBinding``) and of
the DOM ``Transformer`` that re-serializes a document after namespace alias rewriting
(``SecureXml.rewriteNamespaces``):

* JAXB output (:func:`serialize`): ``standalone="yes"`` declaration, no whitespace, the root
  declares every bound prefix in the binding's fixed order, attributes in field order, an empty
  string is written as ``<x></x>`` and an empty value object as ``<x/>``; only ``<``, ``&`` and
  ``>`` are escaped in text.
* Rewritten output (``replacements`` not empty): the declaration loses ``standalone``, the root
  declarations are sorted by name and keep their canonical URIs, an element moved to an alias
  namespace declares its prefix locally, attributes are sorted by name and empty elements are
  always ``<x/>``.

Builders create plain lxml elements; prefixes are chosen by the serializer, so elements made by
profile hooks may use any prefix (or none) for a known namespace.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime

from lxml import etree

from epp_library._compat import is_blank
from epp_library.commands.contact import (
    ContactCheck,
    ContactCreate,
    ContactDelete,
    ContactInfo,
    ContactTransfer,
    ContactUpdate,
)
from epp_library.commands.domain import (
    DomainCheck,
    DomainCreate,
    DomainDelete,
    DomainInfo,
    DomainRenew,
    DomainTransfer,
    DomainUpdate,
)
from epp_library.commands.host import HostCheck, HostCreate, HostDelete, HostInfo, HostUpdate
from epp_library.commands.poll import Poll
from epp_library.commands.rgp import RgpRestore
from epp_library.commands.secdns import DsData, KeyData, SecDnsCreate, SecDnsUpdate
from epp_library.commands.values import (
    ContactReference,
    Disclose,
    DomainHostAttribute,
    HostAddress,
    PostalInfo,
    TransferAction,
)
from epp_library.xml.names import (
    CONTACT_NS,
    DOMAIN_NS,
    EPP_NS,
    HOST_NS,
    PREFIXES,
    RGP_NS,
    SECDNS_NS,
)
from epp_library.xml.secure import XML_DECLARATION

__all__ = [
    "STANDARD_DECLARATIONS",
    "Declarations",
    "add",
    "encode_standard",
    "epp",
    "java_instant",
    "rgp_update",
    "secdns_create",
    "secdns_update",
    "serialize",
]

Declarations = Sequence[tuple[str | None, str]]
"""Ordered root namespace declarations: ``(prefix, uri)``; ``None`` is the default namespace."""

STANDARD_DECLARATIONS: tuple[tuple[str | None, str], ...] = (
    (None, EPP_NS),
    ("secDNS", SECDNS_NS),
    ("domain", DOMAIN_NS),
    ("contact", CONTACT_NS),
    ("host", HOST_NS),
    ("rgp", RGP_NS),
)
"""Root declarations of the core JAXB binding (Java ``EppXmlBinding.standard()``) in its order."""

_PLAIN_DECLARATION = '<?xml version="1.0" encoding="UTF-8"?>'


# ------------------------------------------------------------------------------------ builders


def epp(name: str) -> str:
    """Clark name of an element in the EPP base namespace."""
    return f"{{{EPP_NS}}}{name}"


def add(
    parent: etree._Element,
    namespace: str | None,
    name: str,
    text: str | None = None,
    attributes: Iterable[tuple[str, str | None]] = (),
) -> etree._Element:
    """Appends ``<namespace:name>``; ``text=None`` gives an empty element, ``""`` an empty string.

    Attributes whose value is ``None`` are omitted (JAXB omits ``null`` fields); the given order
    is the JAXB field order.
    """
    tag = name if namespace is None else f"{{{namespace}}}{name}"
    element = etree.SubElement(parent, tag)
    for key, value in attributes:
        if value is not None:
            element.set(key, value)
    if text is not None:
        element.text = text
    return element


def _optional(parent: etree._Element, namespace: str, name: str, value: str | None) -> None:
    """JAXB ``String`` field: ``None`` omits the element, ``""`` writes ``<x></x>``."""
    if value is not None:
        add(parent, namespace, name, value)


def _blank_to_none(value: str | None) -> str | None:
    return None if value is None or is_blank(value) else value


def java_instant(value: datetime) -> str:
    """``Instant.toString()``: UTC, ``Z``, fraction in groups of three digits when not zero."""
    utc = value.astimezone(UTC)
    text = utc.strftime("%Y-%m-%dT%H:%M:%S")
    micros = utc.microsecond
    if micros:
        text += f".{micros // 1000:03d}" if micros % 1000 == 0 else f".{micros:06d}"
    return text + "Z"


# ------------------------------------------------------------------------- standard commands


def encode_standard(command: object, target: etree._Element) -> bool:
    """Appends the operation element of a standard command to the EPP ``<command>`` element.

    Returns ``False`` for commands the core does not know (Java ``StandardCommandXml.encode``).
    """
    if isinstance(command, ContactCreate):
        _contact_create(_container(target, "create"), command)
    elif isinstance(command, ContactCheck):
        element = add(_container(target, "check"), CONTACT_NS, "check")
        for value in command.ids:
            add(element, CONTACT_NS, "id", value)
    elif isinstance(command, ContactInfo):
        element = add(_container(target, "info"), CONTACT_NS, "info")
        add(element, CONTACT_NS, "id", command.id)
        if not is_blank(command.auth_info):
            _contact_auth(element, command.auth_info)
    elif isinstance(command, ContactDelete):
        element = add(_container(target, "delete"), CONTACT_NS, "delete")
        add(element, CONTACT_NS, "id", command.id)
    elif isinstance(command, ContactUpdate):
        _contact_update(_container(target, "update"), command)
    elif isinstance(command, ContactTransfer):
        element = add(_container(target, "transfer", command.action), CONTACT_NS, "transfer")
        add(element, CONTACT_NS, "id", command.id)
        if not is_blank(command.auth_info):
            _contact_auth(element, command.auth_info)
    elif isinstance(command, DomainCheck):
        element = add(_container(target, "check"), DOMAIN_NS, "check")
        for value in command.names:
            add(element, DOMAIN_NS, "name", value)
    elif isinstance(command, DomainInfo):
        element = add(_container(target, "info"), DOMAIN_NS, "info")
        add(element, DOMAIN_NS, "name", command.name, [("hosts", command.hosts.wire_value)])
        if not is_blank(command.auth_info):
            _domain_auth(element, command.auth_info)
    elif isinstance(command, DomainCreate):
        _domain_create(_container(target, "create"), command)
    elif isinstance(command, DomainDelete):
        element = add(_container(target, "delete"), DOMAIN_NS, "delete")
        add(element, DOMAIN_NS, "name", command.name)
    elif isinstance(command, DomainUpdate):
        _domain_update(_container(target, "update"), command)
    elif isinstance(command, DomainRenew):
        element = add(_container(target, "renew"), DOMAIN_NS, "renew")
        add(element, DOMAIN_NS, "name", command.name)
        add(element, DOMAIN_NS, "curExpDate", command.current_expiration.isoformat())
        _period(element, command.years, "y")
    elif isinstance(command, DomainTransfer):
        element = add(_container(target, "transfer", command.action), DOMAIN_NS, "transfer")
        add(element, DOMAIN_NS, "name", command.name)
        _period(element, command.years, "y")
        if not is_blank(command.auth_info):
            roid = None if is_blank(command.auth_info_roid) else command.auth_info_roid
            _domain_auth(element, command.auth_info, roid)
    elif isinstance(command, HostCheck):
        element = add(_container(target, "check"), HOST_NS, "check")
        for value in command.names:
            add(element, HOST_NS, "name", value)
    elif isinstance(command, HostInfo):
        element = add(_container(target, "info"), HOST_NS, "info")
        add(element, HOST_NS, "name", command.name)
    elif isinstance(command, HostCreate):
        element = add(_container(target, "create"), HOST_NS, "create")
        add(element, HOST_NS, "name", command.name)
        for address in command.addresses:
            _host_address(element, address)
    elif isinstance(command, HostDelete):
        element = add(_container(target, "delete"), HOST_NS, "delete")
        add(element, HOST_NS, "name", command.name)
    elif isinstance(command, HostUpdate):
        _host_update(_container(target, "update"), command)
    elif isinstance(command, Poll):
        add(
            target,
            EPP_NS,
            "poll",
            attributes=[
                ("op", "ack" if command.acknowledge else "req"),
                ("msgID", command.message_id if command.acknowledge else None),
            ],
        )
    else:
        return False
    return True


def _container(
    target: etree._Element, name: str, action: TransferAction | None = None
) -> etree._Element:
    """EPP operation element (``EppWire.ObjectContainer``); ``op`` only for transfers."""
    return add(target, EPP_NS, name, attributes=[("op", None if action is None else action.wire)])


def _contact_auth(parent: etree._Element, password: str) -> None:
    auth = add(parent, CONTACT_NS, "authInfo")
    add(auth, CONTACT_NS, "pw", password)


def _domain_auth(parent: etree._Element, password: str, roid: str | None = None) -> None:
    auth = add(parent, DOMAIN_NS, "authInfo")
    add(auth, DOMAIN_NS, "pw", password, [("roid", roid)])


def _contact_create(container: etree._Element, command: ContactCreate) -> None:
    element = add(container, CONTACT_NS, "create")
    add(element, CONTACT_NS, "id", command.id)
    postal = add(element, CONTACT_NS, "postalInfo", attributes=[("type", "int")])
    _optional(postal, CONTACT_NS, "name", _blank_to_none(command.name))
    _optional(postal, CONTACT_NS, "org", _blank_to_none(command.organization))
    _address(
        postal,
        command.streets,
        command.city,
        command.province,
        command.postal_code,
        command.country,
    )
    if command.local_postal_info is not None:
        _postal_info(element, command.local_postal_info)
    _phone(element, "voice", _blank_to_none(command.voice))
    _phone(element, "fax", _blank_to_none(command.fax))
    _optional(element, CONTACT_NS, "email", command.email)
    _contact_auth(element, command.auth_info)
    _disclose(element, command.disclose)


def _address(
    parent: etree._Element,
    streets: Sequence[str],
    city: str | None,
    province: str | None,
    postal_code: str | None,
    country: str | None,
) -> None:
    address = add(parent, CONTACT_NS, "addr")
    for street in streets:
        add(address, CONTACT_NS, "street", street)
    _optional(address, CONTACT_NS, "city", city)
    _optional(address, CONTACT_NS, "sp", _blank_to_none(province))
    _optional(address, CONTACT_NS, "pc", _blank_to_none(postal_code))
    _optional(address, CONTACT_NS, "cc", country)


def _postal_info(parent: etree._Element, source: PostalInfo) -> None:
    postal = add(parent, CONTACT_NS, "postalInfo", attributes=[("type", source.type)])
    _optional(postal, CONTACT_NS, "name", source.name)
    _optional(postal, CONTACT_NS, "org", source.organization)
    if source.city is not None:
        _address(
            postal,
            source.streets,
            source.city,
            source.province,
            source.postal_code,
            source.country,
        )


def _phone(parent: etree._Element, name: str, value: str | None) -> None:
    if value is not None:
        add(parent, CONTACT_NS, name, value)


def _disclose(parent: etree._Element, source: Disclose | None) -> None:
    if source is None:
        return
    element = add(
        parent, CONTACT_NS, "disclose", attributes=[("flag", "1" if source.flag else "0")]
    )
    for field in source.ordered_fields:
        add(element, CONTACT_NS, field.element, attributes=[("type", field.type)])


def _statuses(parent: etree._Element, namespace: str, statuses: Sequence[str]) -> None:
    for status in statuses:
        add(parent, namespace, "status", attributes=[("s", status)])


def _contact_update(container: etree._Element, command: ContactUpdate) -> None:
    element = add(container, CONTACT_NS, "update")
    add(element, CONTACT_NS, "id", command.id)
    for name, statuses in (("add", command.add_statuses), ("rem", command.remove_statuses)):
        if statuses:
            _statuses(add(element, CONTACT_NS, name), CONTACT_NS, statuses)
    if (
        command.postal_info
        or command.voice is not None
        or command.fax is not None
        or command.email is not None
        or command.auth_info is not None
        or command.disclose is not None
    ):
        change = add(element, CONTACT_NS, "chg")
        for postal in command.postal_info:
            _postal_info(change, postal)
        _phone(change, "voice", command.voice)
        _phone(change, "fax", command.fax)
        _optional(change, CONTACT_NS, "email", command.email)
        if command.auth_info is not None:
            auth = add(change, CONTACT_NS, "authInfo")
            if is_blank(command.auth_info):
                add(auth, CONTACT_NS, "null")
            else:
                add(auth, CONTACT_NS, "pw", command.auth_info)
        _disclose(change, command.disclose)


def _period(parent: etree._Element, value: int | None, unit: str) -> None:
    if value is not None:
        add(parent, DOMAIN_NS, "period", str(value), [("unit", unit)])


def _nameservers(
    parent: etree._Element, names: Sequence[str], attributes: Sequence[DomainHostAttribute]
) -> None:
    if not names and not attributes:
        return
    ns = add(parent, DOMAIN_NS, "ns")
    for name in names:
        add(ns, DOMAIN_NS, "hostObj", name)
    for attribute in attributes:
        host = add(ns, DOMAIN_NS, "hostAttr")
        add(host, DOMAIN_NS, "hostName", attribute.host_name)
        for address in attribute.addresses:
            add(host, DOMAIN_NS, "hostAddr", address.address, [("ip", address.ip_version)])


def _domain_contact(parent: etree._Element, reference: ContactReference) -> None:
    add(parent, DOMAIN_NS, "contact", reference.id, [("type", reference.type)])


def _domain_create(container: etree._Element, command: DomainCreate) -> None:
    element = add(container, DOMAIN_NS, "create")
    add(element, DOMAIN_NS, "name", command.name)
    _period(element, command.years, command.period_unit)
    _nameservers(element, command.nameservers, command.host_attributes)
    _optional(element, DOMAIN_NS, "registrant", _blank_to_none(command.registrant))
    for reference in command.contacts:
        _domain_contact(element, reference)
    _domain_auth(element, command.auth_info)


def _domain_change_set(
    parent: etree._Element,
    name: str,
    names: Sequence[str],
    attributes: Sequence[DomainHostAttribute],
    contacts: Sequence[ContactReference],
    statuses: Sequence[str],
) -> None:
    if not names and not attributes and not contacts and not statuses:
        return
    element = add(parent, DOMAIN_NS, name)
    _nameservers(element, names, attributes)
    for reference in contacts:
        _domain_contact(element, reference)
    _statuses(element, DOMAIN_NS, statuses)


def _domain_update(container: etree._Element, command: DomainUpdate) -> None:
    element = add(container, DOMAIN_NS, "update")
    add(element, DOMAIN_NS, "name", command.name)
    _domain_change_set(
        element,
        "add",
        command.add_nameservers,
        command.add_host_attributes,
        command.add_contacts,
        command.add_statuses,
    )
    _domain_change_set(
        element,
        "rem",
        command.remove_nameservers,
        command.remove_host_attributes,
        command.remove_contacts,
        command.remove_statuses,
    )
    restore = any(isinstance(item, RgpRestore) for item in command.extensions)
    if not is_blank(command.registrant) or not is_blank(command.auth_info) or restore:
        # RFC 3915 3.2.1: a restore is carried by a domain:update with an empty domain:chg.
        change = add(element, DOMAIN_NS, "chg")
        _optional(change, DOMAIN_NS, "registrant", _blank_to_none(command.registrant))
        if not is_blank(command.auth_info):
            _domain_auth(change, command.auth_info)


def _host_address(parent: etree._Element, address: HostAddress) -> None:
    add(parent, HOST_NS, "addr", address.address, [("ip", address.ip_version)])


def _host_update(container: etree._Element, command: HostUpdate) -> None:
    element = add(container, HOST_NS, "update")
    add(element, HOST_NS, "name", command.name)
    for name, addresses, statuses in (
        ("add", command.add_addresses, command.add_statuses),
        ("rem", command.remove_addresses, command.remove_statuses),
    ):
        if addresses or statuses:
            change_set = add(element, HOST_NS, name)
            for address in addresses:
                _host_address(change_set, address)
            _statuses(change_set, HOST_NS, statuses)
    if not is_blank(command.new_name):
        change = add(element, HOST_NS, "chg")
        add(change, HOST_NS, "name", command.new_name)


# --------------------------------------------------------------------- standard extensions


def _key_data(parent: etree._Element, key: KeyData) -> None:
    element = add(parent, SECDNS_NS, "keyData")
    add(element, SECDNS_NS, "flags", str(key.flags))
    add(element, SECDNS_NS, "protocol", str(key.protocol))
    add(element, SECDNS_NS, "alg", str(key.algorithm))
    add(element, SECDNS_NS, "pubKey", key.public_key)


def _ds_data(parent: etree._Element, ds: DsData) -> None:
    element = add(parent, SECDNS_NS, "dsData")
    add(element, SECDNS_NS, "keyTag", str(ds.key_tag))
    add(element, SECDNS_NS, "alg", str(ds.algorithm))
    add(element, SECDNS_NS, "digestType", str(ds.digest_type))
    add(element, SECDNS_NS, "digest", ds.digest)
    if ds.key_data is not None:
        _key_data(element, ds.key_data)


def _records(parent: etree._Element, ds: Sequence[DsData], keys: Sequence[KeyData]) -> None:
    for item in ds:
        _ds_data(parent, item)
    for key in keys:
        _key_data(parent, key)


def secdns_create(source: SecDnsCreate) -> etree._Element:
    """RFC 5910 ``<secDNS:create>`` for a domain:create extension block."""
    element = etree.Element(f"{{{SECDNS_NS}}}create")
    if source.max_sig_life is not None:
        add(element, SECDNS_NS, "maxSigLife", str(source.max_sig_life))
    _records(element, source.ds_data, source.key_data)
    return element


def secdns_update(source: SecDnsUpdate) -> etree._Element:
    """RFC 5910 ``<secDNS:update>``: removals, additions, then the new maxSigLife."""
    element = etree.Element(f"{{{SECDNS_NS}}}update")
    if source.urgent:
        element.set("urgent", "true")
    if source.remove_all or source.remove_ds or source.remove_keys:
        remove = add(element, SECDNS_NS, "rem")
        if source.remove_all:
            add(remove, SECDNS_NS, "all", "true")
        _records(remove, source.remove_ds, source.remove_keys)
    if source.add_ds or source.add_keys:
        _records(add(element, SECDNS_NS, "add"), source.add_ds, source.add_keys)
    if source.max_sig_life is not None:
        change = add(element, SECDNS_NS, "chg")
        add(change, SECDNS_NS, "maxSigLife", str(source.max_sig_life))
    return element


def rgp_update(source: RgpRestore) -> etree._Element:
    """RFC 3915 ``<rgp:update><rgp:restore op="..."/></rgp:update>`` with an optional report."""
    element = etree.Element(f"{{{RGP_NS}}}update")
    restore = add(element, RGP_NS, "restore", attributes=[("op", source.operation.wire)])
    report = source.report
    if report is not None:
        body = add(restore, RGP_NS, "report")
        add(body, RGP_NS, "preData", report.pre_data)
        add(body, RGP_NS, "postData", report.post_data)
        add(body, RGP_NS, "delTime", java_instant(report.deleted_at))
        add(body, RGP_NS, "resTime", java_instant(report.restored_at))
        add(body, RGP_NS, "resReason", report.reason)
        for statement in report.statements:
            add(body, RGP_NS, "statement", statement)
        _optional(body, RGP_NS, "other", _blank_to_none(report.other))
    return element


# ---------------------------------------------------------------------------------- serializer


def serialize(
    root: etree._Element,
    declarations: Declarations = STANDARD_DECLARATIONS,
    replacements: Mapping[str, str] | None = None,
) -> str:
    """Complete outgoing document.

    Without ``replacements`` this is the JAXB marshaller output; with them, the output of the Java
    ``Transformer`` after moving elements from each key namespace to its value (alias) namespace.
    """
    rewritten = bool(replacements)
    writer = _Writer(declarations, dict(replacements or {}), rewritten)
    writer.root(root)
    head = _PLAIN_DECLARATION if rewritten else XML_DECLARATION
    return head + "".join(writer.out)


class _Writer:
    __slots__ = ("generated", "out", "prefixes", "replacements", "rewritten", "root_declarations")

    def __init__(
        self, declarations: Declarations, replacements: dict[str, str], rewritten: bool
    ) -> None:
        self.root_declarations = list(declarations)
        self.prefixes: dict[str, str | None] = {}
        for prefix, uri in self.root_declarations:
            self.prefixes.setdefault(uri, prefix)
        for prefix, uri in PREFIXES.items():
            self.prefixes.setdefault(uri, prefix)
        self.replacements = replacements
        self.rewritten = rewritten
        self.generated = 0
        self.out: list[str] = []

    def root(self, element: etree._Element) -> None:
        scope: dict[str | None, str] = {}
        declarations: list[tuple[str | None, str]] = []
        for prefix, uri in self.root_declarations:
            if prefix not in scope:
                scope[prefix] = uri
                declarations.append((prefix, uri))
        if self.rewritten:
            declarations.sort(key=lambda item: _xmlns_name(item[0]))
        self.element(element, scope, declarations)

    def prefix_for(self, element: etree._Element, namespace: str) -> str | None:
        if namespace in self.prefixes:
            return self.prefixes[namespace]
        prefix = element.prefix
        if prefix is None:
            self.generated += 1
            prefix = f"ns{self.generated}"
        self.prefixes[namespace] = prefix
        return prefix

    def element(
        self,
        element: etree._Element,
        inherited: dict[str | None, str],
        declarations: list[tuple[str | None, str]],
    ) -> None:
        scope = dict(inherited)
        for prefix, uri in declarations:
            scope[prefix] = uri
        local_declarations: list[tuple[str | None, str]] = []
        qualified = etree.QName(element)
        namespace = qualified.namespace
        if namespace is None:
            name = qualified.localname
            if scope.get(None, ""):
                local_declarations.append((None, ""))
                scope[None] = ""
        else:
            prefix = self.prefix_for(element, namespace)
            wire_namespace = self.replacements.get(namespace, namespace)
            if scope.get(prefix) != wire_namespace:
                local_declarations.append((prefix, wire_namespace))
                scope[prefix] = wire_namespace
            name = qualified.localname if prefix is None else f"{prefix}:{qualified.localname}"
        attributes: list[tuple[str, str]] = []
        for key, value in element.attrib.items():
            attribute = etree.QName(key)
            if attribute.namespace is None:
                attributes.append((attribute.localname, str(value)))
                continue
            prefix = self.prefix_for(element, attribute.namespace)
            wire_namespace = self.replacements.get(attribute.namespace, attribute.namespace)
            if prefix is None or scope.get(prefix) != wire_namespace:
                if prefix is None:
                    self.generated += 1
                    prefix = f"ns{self.generated}"
                local_declarations.append((prefix, wire_namespace))
                scope[prefix] = wire_namespace
            attributes.append((f"{prefix}:{attribute.localname}", str(value)))
        if self.rewritten:
            attributes.sort(key=lambda item: item[0])
        out = self.out
        out.append("<" + name)
        for prefix, uri in [*declarations, *local_declarations]:
            out.append(f' {_xmlns_name(prefix)}="{self.attribute(uri)}"')
        for key, value in attributes:
            out.append(f' {key}="{self.attribute(value)}"')
        children = [item for item in element if isinstance(item.tag, str)]
        text = element.text
        if self.rewritten and text == "":
            text = None
        if text is None and not children:
            out.append("/>")
            return
        out.append(">")
        if text:
            out.append(self.text(text))
        for item in children:
            self.element(item, scope, [])
        out.append(f"</{name}>")

    def text(self, value: str) -> str:
        value = value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        if self.rewritten:
            value = value.replace("\r", "&#13;")
        return value

    def attribute(self, value: str) -> str:
        value = (
            value.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
        )
        if self.rewritten:
            value = value.replace("\n", "&#10;").replace("\r", "&#13;").replace("\t", "&#9;")
        return value


def _xmlns_name(prefix: str | None) -> str:
    return "xmlns" if prefix is None else f"xmlns:{prefix}"
