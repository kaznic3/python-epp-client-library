"""Best-effort reading of a response the typed codec rejected (Java ``RawResponseXml``).

Nothing here raises: it only helps to decide whether the session survived and which poll message
can still be acknowledged.
"""

from __future__ import annotations

import re
from datetime import datetime

from lxml import etree

from epp_library._compat import is_blank, java_trim, parse_instant
from epp_library.results import EppMessageQueue
from epp_library.xml import secure
from epp_library.xml.names import EPP_NS

__all__ = ["message_queue", "parse_java_int", "result_codes", "transaction_ids"]

_INT = re.compile(r"[+-]?\d+")


def parse_java_int(text: str | None) -> int | None:
    """``Integer.parseInt`` semantics: optional sign, digits only, 32-bit range; else ``None``."""
    if text is None or not _INT.fullmatch(text):
        return None
    value = int(text)
    if not -(2**31) <= value <= 2**31 - 1:
        return None
    return value


def result_codes(xml: str | None) -> list[int]:
    """Result codes of an EPP response in wire order; garbled codes are skipped.

    Empty when the XML is not a parseable EPP response.
    """
    response = _response(xml)
    if response is None:
        return []
    codes: list[int] = []
    for result in secure.children(response, EPP_NS, "result"):
        code = parse_java_int(java_trim(result.get("code", "")))
        if code is not None:
            codes.append(code)
    return codes


def message_queue(xml: str | None) -> EppMessageQueue | None:
    """Queue state of an EPP response, read without the strict checks of the poll decoder.

    ``None`` when the response has no readable ``<msgQ>``.
    """
    try:
        response = _response(xml)
        if response is None:
            return None
        queue = secure.child(response, EPP_NS, "msgQ")
        if queue is None:
            return None
        count = parse_java_int(java_trim(queue.get("count", "")))
        return EppMessageQueue(
            0 if count is None else count,
            queue.get("id", ""),
            _lenient_instant(_child_text(queue, "qDate")),
            _child_text(queue, "msg") or "",
        )
    except Exception:
        return None


def transaction_ids(xml: str | None) -> tuple[str, str]:
    """``(clTRID, svTRID)`` of an EPP response; empty strings for what cannot be read."""
    try:
        response = _response(xml)
        transaction = None if response is None else secure.child(response, EPP_NS, "trID")
        if transaction is None:
            return "", ""
        return (
            java_trim(_child_text(transaction, "clTRID") or ""),
            java_trim(_child_text(transaction, "svTRID") or ""),
        )
    except Exception:
        return "", ""


def _lenient_instant(value: str | None) -> datetime | None:
    if value is None or is_blank(value):
        return None
    try:
        return parse_instant(java_trim(value))
    except ValueError:
        return None


def _response(xml: str | None) -> etree._Element | None:
    if xml is None or is_blank(xml):
        return None
    try:
        root = secure.parse(xml)
        if secure.namespace_of(root) != EPP_NS:
            return None
        return secure.child(root, EPP_NS, "response")
    except Exception:
        return None


def _child_text(parent: etree._Element, name: str) -> str | None:
    found = secure.child(parent, EPP_NS, name)
    return None if found is None else secure.text_content(found)
