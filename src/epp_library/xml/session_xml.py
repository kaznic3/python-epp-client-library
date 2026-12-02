"""Session-level EPP documents: hello, login and logout (Java ``SessionXml``).

Login XML contains credentials and must not be logged unredacted. Element order follows the
JAXB ``propOrder`` of ``EppWire.Command`` and ``EppWire.Login``. The documents are written by the
core JAXB binding, so the root declares the EPP default namespace and the secDNS, domain, contact,
host and rgp prefixes exactly as the Java output does.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable

from lxml import etree

from kaznic_epp.xml.encode import STANDARD_DECLARATIONS, serialize
from kaznic_epp.xml.names import EPP_NS

__all__ = ["command_hello", "hello", "login", "logout"]


def _epp(name: str) -> str:
    return f"{{{EPP_NS}}}{name}"


def _envelope() -> etree._Element:
    return etree.Element(_epp("epp"))


def to_document(root: etree._Element) -> str:
    """JAXB output of the core binding (``standalone="yes"``, fixed root declarations)."""
    return serialize(root, STANDARD_DECLARATIONS)


def _text(parent: etree._Element, name: str, value: str) -> etree._Element:
    element = etree.SubElement(parent, _epp(name))
    element.text = value
    return element


def hello() -> str:
    """RFC 5730 ``<hello/>`` document."""
    root = _envelope()
    etree.SubElement(root, _epp("hello"))
    return to_document(root)


def command_hello() -> str:
    """Hello wrapped in a ``<command>`` element, for registries that expect it (KazNIC)."""
    root = _envelope()
    command = etree.SubElement(root, _epp("command"))
    etree.SubElement(command, _epp("hello"))
    return to_document(root)


def login(
    client_id: str,
    password: str,
    object_uris: Iterable[str],
    extension_uris: Iterable[str] = (),
    language: str = "en",
    *,
    new_password: str | None = None,
    version: str = "1.0",
) -> str:
    """RFC 5730 2.9.1.1 login with a fresh ``login-<uuid>`` clTRID.

    ``new_password`` is sent as ``<newPW>`` unless ``None`` or empty; an empty
    ``extension_uris`` omits ``<svcExtension>``.
    """
    root = _envelope()
    command = etree.SubElement(root, _epp("command"))
    element = etree.SubElement(command, _epp("login"))
    _text(element, "clID", client_id)
    _text(element, "pw", password)
    if new_password:
        _text(element, "newPW", new_password)
    options = etree.SubElement(element, _epp("options"))
    _text(options, "version", version)
    _text(options, "lang", language)
    services = etree.SubElement(element, _epp("svcs"))
    for uri in object_uris:
        _text(services, "objURI", uri)
    extensions = list(extension_uris)
    if extensions:
        service_extension = etree.SubElement(services, _epp("svcExtension"))
        for uri in extensions:
            _text(service_extension, "extURI", uri)
    _text(command, "clTRID", f"login-{uuid.uuid4()}")
    return to_document(root)


def logout() -> str:
    """Logout command with a fresh ``logout-<uuid>`` clTRID."""
    root = _envelope()
    command = etree.SubElement(root, _epp("command"))
    etree.SubElement(command, _epp("logout"))
    _text(command, "clTRID", f"logout-{uuid.uuid4()}")
    return to_document(root)
