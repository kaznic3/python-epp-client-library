"""Human-readable outline of an RFC 7483 response (Java ``RdapSummary``).

Object class, handle, names, status, events, entities with roles and vCard full names, name
servers, secure DNS data, notices and errors.
"""

from __future__ import annotations

from typing import Any

from epp_library._compat import is_blank
from epp_library.rdap.json_reader import Json

__all__ = ["RdapSummary", "summary_lines"]

_SEARCH_RESULTS = ("domainSearchResults", "nameserverSearchResults", "entitySearchResults")


def summary_lines(json: Any) -> list[str]:
    """Renders the main fields of a parsed RDAP response as indented text lines.

    :param json: value returned by :meth:`Json.parse`, or ``None``
    :returns: lines for display; a placeholder line when the value is not a non-empty object
    """
    root = Json.object(json)
    lines: list[str] = []
    if not root:
        lines.append("(no JSON)")
        return lines
    if "errorCode" in root:
        lines.append(
            f"RDAP error {Json.string(root.get('errorCode'))}: {Json.string(root.get('title'))}"
        )
        lines.extend("  " + Json.string(line) for line in Json.array(root.get("description")))
        return lines
    _object(root, "", lines)
    for key in _SEARCH_RESULTS:
        for item in Json.array(root.get(key)):
            lines.append("—")
            _object(Json.object(item), "  ", lines)
    for notice in Json.array(root.get("notices")):
        lines.append("notice: " + Json.string(Json.object(notice).get("title")))
    return lines


def _object(value: dict[str, Any], indent: str, lines: list[str]) -> None:
    _add(lines, indent, "class", value.get("objectClassName"))
    _add(lines, indent, "handle", value.get("handle"))
    _add(lines, indent, "ldhName", value.get("ldhName"))
    _add(lines, indent, "unicodeName", value.get("unicodeName"))
    status = Json.array(value.get("status"))
    if status:
        lines.append(indent + "status: " + ", ".join(Json.string(item) for item in status))
    for event in Json.array(value.get("events")):
        item = Json.object(event)
        lines.append(
            f"{indent}event: {Json.string(item.get('eventAction'))} "
            f"{Json.string(item.get('eventDate'))}"
        )
    for nameserver in Json.array(value.get("nameservers")):
        lines.append(indent + "ns: " + Json.string(Json.object(nameserver).get("ldhName")))
    secure = Json.object(value.get("secureDNS"))
    if secure:
        lines.append(
            indent + "secureDNS: delegationSigned=" + Json.string(secure.get("delegationSigned"))
        )
        for ds in Json.array(secure.get("dsData")):
            item = Json.object(ds)
            fields = (item.get(key) for key in ("keyTag", "algorithm", "digestType", "digest"))
            lines.append(indent + "  DS " + " ".join(Json.string(field) for field in fields))
    for entity in Json.array(value.get("entities")):
        item = Json.object(entity)
        roles = ", ".join(Json.string(role) for role in Json.array(item.get("roles")))
        lines.append(
            f"{indent}entity {Json.string(item.get('handle'))} [{roles}]{_full_name(item)}"
        )


def _full_name(entity: dict[str, Any]) -> str:
    """jCard (RFC 7095) ``fn`` property of an entity, if present."""
    vcard = Json.array(entity.get("vcardArray"))
    if len(vcard) < 2:
        return ""
    for prop in Json.array(vcard[1]):
        parts = Json.array(prop)
        if len(parts) >= 4 and Json.string(parts[0]) == "fn":
            return " — " + Json.string(parts[3])
    return ""


def _add(lines: list[str], indent: str, label: str, value: Any) -> None:
    if value is not None and not is_blank(Json.string(value)):
        lines.append(f"{indent}{label}: {Json.string(value)}")


class RdapSummary:
    """Namespace mirroring the Java ``RdapSummary`` utility class."""

    __slots__ = ()

    lines = staticmethod(summary_lines)
