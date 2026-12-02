"""Hardened XML parsing and serialization (Java ``SecureXml``).

Untrusted XML is parsed only through :func:`parse`: no DOCTYPE, no entity expansion, no network,
no DTD loading, no huge trees.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from lxml import etree

__all__ = [
    "XML_DECLARATION",
    "child",
    "children",
    "local_name",
    "namespace_of",
    "parse",
    "rewrite_namespaces",
    "rewrite_namespaces_text",
    "serialize",
    "serialize_compact",
    "text_content",
    "to_document",
]

XML_DECLARATION = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
"""Declaration written by the Java JAXB marshaller in front of every outgoing document."""

_PLAIN_DECLARATION = '<?xml version="1.0" encoding="UTF-8"?>'
_UNSAFE = "Unsafe or invalid XML"


def _parser() -> etree.XMLParser:
    return etree.XMLParser(
        encoding="utf-8",
        resolve_entities=False,
        no_network=True,
        load_dtd=False,
        dtd_validation=False,
        huge_tree=False,
        remove_blank_text=False,
    )


def parse(text: str) -> etree._Element:
    """Parses namespace-aware XML and returns the root element.

    The declared encoding is ignored (the text is already decoded, as with Java's
    ``StringReader``). Raises ``ValueError("Unsafe or invalid XML")`` for malformed XML and for
    any document with a DOCTYPE.
    """
    try:
        if not isinstance(text, str):
            raise TypeError("XML text must be str")
        root = etree.fromstring(text.encode("utf-8"), _parser())
        docinfo: Any = root.getroottree().docinfo
        if docinfo.doctype or docinfo.internalDTD is not None or docinfo.externalDTD is not None:
            raise ValueError("DOCTYPE is not allowed")
    except Exception as error:
        raise ValueError(_UNSAFE) from error
    return root


def local_name(element: etree._Element) -> str | None:
    """Local name of an element; ``None`` for comments and processing instructions."""
    if not isinstance(element.tag, str):
        return None
    return etree.QName(element).localname


def namespace_of(element: etree._Element) -> str | None:
    """Namespace URI of an element; ``None`` when it has none or is not an element."""
    if not isinstance(element.tag, str):
        return None
    return etree.QName(element).namespace


def children(parent: etree._Element, namespace: str | None, name: str) -> list[etree._Element]:
    """Direct child elements with the given namespace and local name, in document order."""
    found: list[etree._Element] = []
    for node in parent:
        if (
            isinstance(node.tag, str)
            and local_name(node) == name
            and namespace_of(node) == namespace
        ):
            found.append(node)
    return found


def child(parent: etree._Element, namespace: str | None, name: str) -> etree._Element | None:
    """First direct child element with the given namespace and local name."""
    found = children(parent, namespace, name)
    return found[0] if found else None


def text_content(node: etree._Element) -> str:
    """DOM ``getTextContent``: concatenated text of the element and its descendant elements.

    Comments and processing instructions contribute nothing (their tails do).
    """
    parts: list[str] = []
    _collect_text(node, parts)
    return "".join(parts)


def _collect_text(node: etree._Element, parts: list[str]) -> None:
    if isinstance(node.tag, str) and node.text:
        parts.append(node.text)
    if isinstance(node.tag, str):
        for item in node:
            _collect_text(item, parts)
            if item.tail:
                parts.append(item.tail)


def serialize(root: etree._Element) -> str:
    """Indented serialization with an XML declaration (for diagnostics)."""
    copy = _copy(root)
    etree.indent(copy, space="    ")
    body = etree.tostring(copy, encoding="unicode")
    return f"{_PLAIN_DECLARATION}\n{body}\n"


def serialize_compact(root: etree._Element) -> str:
    """Serialization with an XML declaration and without added whitespace."""
    return _PLAIN_DECLARATION + etree.tostring(root, encoding="unicode")


def to_document(root: etree._Element) -> str:
    """Outgoing EPP document: JAXB-style declaration followed by compact XML."""
    return XML_DECLARATION + etree.tostring(root, encoding="unicode")


def _copy(root: etree._Element) -> etree._Element:
    return etree.fromstring(etree.tostring(root), _parser())


def rewrite_namespaces(root: etree._Element, replacements: Mapping[str, str]) -> etree._Element:
    """Moves elements and attributes from one namespace URI to another, keeping prefixes.

    Returns a rewritten copy (lxml cannot rebind a prefix in place); the input is returned
    unchanged when ``replacements`` is empty.
    """
    if not replacements:
        return root
    return _rewrite(root, None, replacements)


def rewrite_namespaces_text(xml: str, replacements: Mapping[str, str]) -> str:
    """Text variant: compact rewritten XML, or the input unchanged for empty replacements."""
    if not replacements:
        return xml
    return serialize_compact(rewrite_namespaces(parse(xml), replacements))


def _rewrite(
    node: etree._Element, parent: etree._Element | None, replacements: Mapping[str, str]
) -> etree._Element:
    original_parent = node.getparent()
    inherited = original_parent.nsmap if original_parent is not None else {}
    declared = {
        prefix: replacements.get(uri, uri)
        for prefix, uri in node.nsmap.items()
        if inherited.get(prefix) != uri
    }
    qualified = etree.QName(node)
    namespace = qualified.namespace
    if namespace is not None:
        namespace = replacements.get(namespace, namespace)
    tag = qualified.localname if namespace is None else f"{{{namespace}}}{qualified.localname}"
    attributes: dict[str, str] = {}
    for key, value in node.attrib.items():
        name = etree.QName(key)
        attribute_ns = name.namespace
        if attribute_ns is not None:
            attribute_ns = replacements.get(attribute_ns, attribute_ns)
        key_name = name.localname if attribute_ns is None else f"{{{attribute_ns}}}{name.localname}"
        attributes[key_name] = str(value)
    if parent is None:
        copy = etree.Element(tag, attrib=attributes, nsmap=declared)  # type: ignore[arg-type]
    else:
        copy = etree.SubElement(parent, tag, attrib=attributes, nsmap=declared)  # type: ignore[arg-type]
    copy.text = node.text
    for item in node:
        if isinstance(item.tag, str):
            rewritten = _rewrite(item, copy, replacements)
            rewritten.tail = item.tail
        else:
            clone = _clone_special(item)
            clone.tail = item.tail
            copy.append(clone)
    return copy


def _clone_special(node: etree._Element) -> etree._Element:
    special: Any = node
    if isinstance(special, etree._Comment):
        return etree.Comment(special.text or "")
    if isinstance(special, etree._ProcessingInstruction):
        return etree.ProcessingInstruction(special.target, special.text or "")
    return etree.fromstring(etree.tostring(node))
