"""Structural guards for raw command XML and its optional typed response decoder (Java
``RawCommandXml``)."""

from __future__ import annotations

from lxml import etree

from epp_library._compat import is_blank
from epp_library.profile import CommandLike
from epp_library.xml import secure
from epp_library.xml.names import EPP_NS, object_uri_for_operation

__all__ = ["MAX_REQUEST_XML_BYTES", "require_response_type", "validate_raw_command"]

MAX_REQUEST_XML_BYTES = 16 * 1024 * 1024 - 4
"""Largest UTF-8 request XML that fits into one RFC 5734 frame together with its header."""


def _is_epp(element: etree._Element, name: str) -> bool:
    return secure.namespace_of(element) == EPP_NS and secure.local_name(element) == name


def validate_raw_command(request: str) -> etree._Element:
    """Checks that ``request`` is one safe EPP command and returns its operation element.

    Raises ``ValueError`` for blank or oversized XML, unsafe XML, a non-EPP root, anything but
    exactly one ``<command>``, stray text, a ``<login>`` or anything but one operation.
    """
    if request is None or is_blank(request):
        raise ValueError("EPP XML is required")
    if len(request.encode("utf-8", "replace")) > MAX_REQUEST_XML_BYTES:
        raise ValueError("EPP XML exceeds the frame limit")
    root = secure.parse(request)
    if not _is_epp(root, "epp"):
        raise ValueError("Expected an EPP envelope")
    if root.text is not None and not is_blank(root.text):
        raise ValueError("Unexpected text in EPP envelope")
    command: etree._Element | None = None
    for node in root:
        if isinstance(node.tag, str):
            if command is not None or not _is_epp(node, "command"):
                raise ValueError("Expected exactly one EPP command")
            command = node
        if node.tail is not None and not is_blank(node.tail):
            raise ValueError("Unexpected text in EPP envelope")
    if command is None:
        raise ValueError("EPP command is missing")
    if command.text is not None and not is_blank(command.text):
        raise ValueError("Unexpected text in EPP command")
    operation: etree._Element | None = None
    for node in command:
        if isinstance(node.tag, str):
            if _is_epp(node, "extension") or _is_epp(node, "clTRID"):
                pass
            elif _is_epp(node, "login"):
                raise ValueError("Login is managed by the application connection flow")
            elif operation is not None:
                raise ValueError("Expected exactly one EPP command operation")
            else:
                operation = node
        if node.tail is not None and not is_blank(node.tail):
            raise ValueError("Unexpected text in EPP command")
    if operation is None:
        raise ValueError("Expected exactly one EPP command operation")
    return operation


def require_response_type(operation: etree._Element, response_type: CommandLike) -> None:
    """Checks that the raw operation element matches the typed command used to decode the reply.

    Raises ``ValueError`` when the verb or the object element/namespace differ.
    """
    parts = response_type.operation.split(":", 1)
    if len(parts) != 2 or not _is_epp(operation, parts[1]):
        raise ValueError("XML operation does not match response type")
    object_uri = object_uri_for_operation(response_type.operation)
    if object_uri is not None:
        found: etree._Element | None = None
        for node in operation:
            if isinstance(node.tag, str):
                if found is not None:
                    raise ValueError("Multiple EPP objects")
                found = node
        if (
            found is None
            or secure.namespace_of(found) != object_uri
            or secure.local_name(found) != parts[1]
        ):
            raise ValueError("XML object does not match response type")
