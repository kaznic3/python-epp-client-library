"""HTTPS and service-root validation shared by configured and bootstrapped endpoints.

URLs are plain strings. The checks follow what ``java.net.URI.create`` accepts and what Java
``RdapUris`` then requires: an absolute ``https`` URL with a server-based host, no user info, no
fragment and a port in ``1..65535`` when one is given.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from urllib.parse import urljoin, urlsplit

__all__ = [
    "identity",
    "is_valid_syntax",
    "require_https",
    "resolve",
    "same_origin",
    "service_base",
]

_HTTPS_MESSAGE = "RDAP requires an absolute HTTPS URL without user info or fragment"

# java.net.URI (RFC 2396 plus IPv6 brackets): unreserved, reserved, escaped and "other" chars.
_ASCII_ALLOWED = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    "-_.!~*'()"  # unreserved marks
    ";/?:@&=+$,"  # reserved
    "[]#%"
)
_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
_HOSTNAME = re.compile(rf"(?:{_LABEL}\.)*(?P<top>{_LABEL})\.?")
_IPV4 = re.compile(r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})")
_AUTHORITY = re.compile(r"(?P<host>\[[^\]]*\]|[^:]*)(?::(?P<port>[0-9]*))?")


def is_valid_syntax(text: str) -> bool:
    """Whether ``java.net.URI.create`` would accept the text (characters and escapes only)."""
    if not isinstance(text, str) or _ESCAPE.search(text) or text.count("#") > 1:
        return False
    for char in text:
        if char.isascii():
            if char not in _ASCII_ALLOWED:
                return False
        elif unicodedata.category(char) in ("Cc", "Zs", "Zl", "Zp"):
            return False
    try:
        parts = urlsplit(text)
    except ValueError:
        return False
    # Square brackets are legal only around an IPv6 literal in the authority.
    return not any("[" in part or "]" in part for part in (parts.path, parts.query, parts.fragment))


def _valid_host(host: str) -> bool:
    if host.startswith("["):
        try:
            ipaddress.IPv6Address(host[1:-1])
        except ValueError:
            return False
        return True
    ipv4 = _IPV4.fullmatch(host)
    if ipv4 is not None:
        return all(int(part) <= 255 for part in ipv4.groups())
    match = _HOSTNAME.fullmatch(host)
    # java.net.URI: the rightmost label of a host name starts with a letter.
    return match is not None and match["top"][0].isalpha()


def _port(netloc: str) -> int | None:
    """Port of a server-based authority, ``-1`` when absent; ``None`` if it is not server-based."""
    if "@" in netloc:
        return None
    authority = _AUTHORITY.fullmatch(netloc)
    if authority is None or not authority["host"] or not _valid_host(authority["host"]):
        return None
    port = authority["port"]
    if not port:
        return -1
    if len(port) > 9:
        return None
    return int(port)


def require_https(uri: str) -> str:
    """Returns the URL unchanged if it is an absolute HTTPS URL without user info or fragment.

    :raises ValueError: otherwise (Java ``IllegalArgumentException``)
    """
    if uri is None:
        raise TypeError("RDAP URL")
    if not is_valid_syntax(uri) or "#" in uri:
        raise ValueError(_HTTPS_MESSAGE)
    parts = urlsplit(uri)
    if parts.scheme.lower() != "https":
        raise ValueError(_HTTPS_MESSAGE)
    port = _port(parts.netloc)
    if port is None or port == 0 or port > 65_535:
        raise ValueError(_HTTPS_MESSAGE)
    return uri


def service_base(uri: str) -> str:
    """Validates an RDAP service root and makes sure it ends with ``/``.

    :raises ValueError: if the URL is not HTTPS or carries a query
    """
    require_https(uri)
    if "?" in uri:
        raise ValueError("RDAP base URL must not contain a query")
    return uri if uri.endswith("/") else uri + "/"


def resolve(base: str, reference: str) -> str:
    """``URI.resolve``: resolves a reference (such as a ``Location`` header) against a base.

    :raises ValueError: if the reference is not URI syntax
    """
    if not is_valid_syntax(reference):
        raise ValueError(f"Illegal URI syntax: {reference!r}")
    return urljoin(base, reference)


def _origin(uri: str) -> tuple[str, str, int]:
    parts = urlsplit(uri)
    port = _port(parts.netloc)
    host = _AUTHORITY.fullmatch(parts.netloc)
    name = host["host"] if host is not None else ""
    return parts.scheme.lower(), name.lower(), 443 if port in (None, -1) else port


def same_origin(left: str, right: str) -> bool:
    """Scheme and host compared ignoring case; a missing port counts as 443."""
    return _origin(left) == _origin(right)


def identity(uri: str) -> str:
    """Comparison key in the spirit of ``URI.equals``: scheme and authority ignore case."""
    parts = urlsplit(uri)
    query = "?" + parts.query if "?" in uri else ""
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}{parts.path}{query}"
