"""Decodes an RFC 5730 greeting into :class:`~epp_library.profile.EppGreeting` (Java
``GreetingParser``)."""

from __future__ import annotations

from lxml import etree

from epp_library._compat import java_trim
from epp_library.errors import DecodeError
from epp_library.profile import EppGreeting
from epp_library.xml import secure
from epp_library.xml.names import EPP_NS
from epp_library.xml.raw import parse_java_int

__all__ = ["parse_greeting"]


def parse_greeting(xml: str) -> EppGreeting:
    """Parses greeting XML; blank values are dropped from the advertised sets.

    Raises :class:`DecodeError` (with ``response_xml``) if the XML is not a greeting, the server
    answered with a result instead, or the greeting lists no versions or languages.
    """
    try:
        root = secure.parse(xml)
    except ValueError as error:
        raise DecodeError("Cannot parse EPP XML", response_xml=xml) from error
    if secure.namespace_of(root) != EPP_NS or secure.local_name(root) != "epp":
        raise DecodeError("XML is not an EPP envelope", response_xml=xml)
    greeting = secure.child(root, EPP_NS, "greeting")
    menu = None if greeting is None else secure.child(greeting, EPP_NS, "svcMenu")
    if greeting is None or menu is None:
        response = secure.child(root, EPP_NS, "response")
        result = None if response is None else secure.child(response, EPP_NS, "result")
        if result is not None:
            raw_code = result.get("code")
            code = 0 if raw_code is None else parse_java_int(java_trim(raw_code))
            if code is None:
                raise DecodeError("Cannot parse EPP XML", response_xml=xml)
            message = secure.child(result, EPP_NS, "msg")
            text = "" if message is None else java_trim(secure.text_content(message))
            raise DecodeError(
                f"Server answered with result {code} {text} instead of a greeting",
                response_xml=xml,
            )
        raise DecodeError("Server did not send an EPP greeting", response_xml=xml)
    versions = _values(menu, "version")
    languages = _values(menu, "lang")
    if not versions or not languages:
        raise DecodeError("Greeting has no EPP versions or languages", response_xml=xml)
    server = secure.child(greeting, EPP_NS, "svID")
    extension = secure.child(menu, EPP_NS, "svcExtension")
    return EppGreeting(
        "" if server is None else secure.text_content(server),
        versions,
        languages,
        _values(menu, "objURI"),
        frozenset() if extension is None else _values(extension, "extURI"),
    )


def _values(parent: etree._Element, name: str) -> frozenset[str]:
    items = secure.children(parent, EPP_NS, name)
    values = (java_trim(secure.text_content(item)) for item in items)
    return frozenset(value for value in values if value)
