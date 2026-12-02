"""Removes credentials, identity identifiers and signatures from diagnostic XML (Java
``XmlRedactor``)."""

from __future__ import annotations

from lxml import etree

from epp_library.xml import secure

__all__ = ["MASK", "REDACTION_FAILED", "SECRET_ELEMENTS", "redact", "redact_element"]

MASK = "***"
REDACTION_FAILED = "[XML hidden: redaction failed]"
SECRET_ELEMENTS: frozenset[str] = frozenset(
    {"clPW", "pw", "newPW", "password", "externalIdValue", "signatureValue", "signatureHash"}
)
"""Local names whose whole content is replaced by ``***`` (any namespace)."""


def redact(xml: str) -> str:
    """Formatted XML with secrets replaced by ``***``, or a placeholder if it cannot be parsed."""
    try:
        root = secure.parse(xml)
        redact_element(root)
        return secure.serialize(root)
    except Exception:
        return REDACTION_FAILED


def redact_element(node: etree._Element) -> None:
    """Masks secrets inside an already parsed subtree in place (e.g. a copied extValue)."""
    name = secure.local_name(node)
    if name is None:
        return
    if name in SECRET_ELEMENTS:
        for item in list(node):
            node.remove(item)
        node.text = MASK
        return
    for item in node:
        redact_element(item)
