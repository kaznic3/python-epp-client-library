"""Namespace URIs and the fixed prefix map.

The registry XML dispatcher answers 2400 to auto-generated prefixes such as ``ns2``, so every
outgoing document uses exactly these prefixes (Java ``@XmlNs`` declarations of the core and the
registry 2026 packages).
"""

from __future__ import annotations

from collections.abc import Mapping
from collections.abc import Set as AbstractSet
from types import MappingProxyType

__all__ = [
    "ACCOUNT_NS",
    "ACCOUNT_REQUEST_NS",
    "CONTACT_EXT_NS",
    "CONTACT_NS",
    "DOMAIN_NS",
    "EPP_NS",
    "HOST_NS",
    "KZ_LAW_EXT_NS",
    "NSMAP",
    "PREFIXES",
    "RGP_NS",
    "SECDNS_NS",
    "SRVLOC_NS",
    "STANDARD_EXTENSIONS",
    "advertised_standard_extensions",
    "object_uri",
    "object_uri_for_operation",
    "prefix_for",
    "qname",
    "supported_object_uris",
]

EPP_NS = "urn:ietf:params:xml:ns:epp-1.0"
"""RFC 5730 base namespace (default namespace, no prefix)."""
CONTACT_NS = "urn:ietf:params:xml:ns:contact-1.0"
DOMAIN_NS = "urn:ietf:params:xml:ns:domain-1.0"
HOST_NS = "urn:ietf:params:xml:ns:host-1.0"
SECDNS_NS = "urn:ietf:params:xml:ns:secDNS-1.1"
"""RFC 5910 DNSSEC mapping; the older RFC 4310 secDNS-1.0 is not supported."""
RGP_NS = "urn:ietf:params:xml:ns:rgp-1.0"
"""RFC 3915 Registry Grace Period mapping."""

CONTACT_EXT_NS = "urn:kaznic:params:xml:ns:contact-ext-1.0"
KZ_LAW_EXT_NS = "urn:kaznic:params:xml:ns:kz-law-ext-2.0"
SRVLOC_NS = "urn:kaznic:params:xml:ns:srvloc-1.0"
ACCOUNT_NS = "urn:kaznic:params:xml:ns:account-1.0"
"""Registry account info response namespace (prefix ``account-data``)."""
ACCOUNT_REQUEST_NS = "urn:ietf:params:xml:ns:account-1.0"
"""Registry account info request namespace (prefix ``account``)."""

PREFIXES: Mapping[str | None, str] = MappingProxyType(
    {
        None: EPP_NS,
        "contact": CONTACT_NS,
        "domain": DOMAIN_NS,
        "host": HOST_NS,
        "secDNS": SECDNS_NS,
        "rgp": RGP_NS,
        "contact-ext": CONTACT_EXT_NS,
        "kz-law-ext": KZ_LAW_EXT_NS,
        "srvloc": SRVLOC_NS,
        "account": ACCOUNT_REQUEST_NS,
        "account-data": ACCOUNT_NS,
    }
)
"""Fixed prefix -> namespace map; ``None`` is the default namespace (EPP)."""

NSMAP: Mapping[str | None, str] = PREFIXES
"""Alias usable as an lxml ``nsmap`` (copy it with ``dict(NSMAP)`` when lxml needs a dict)."""

_URI_TO_PREFIX: Mapping[str, str | None] = MappingProxyType(
    {uri: prefix for prefix, uri in PREFIXES.items()}
)

STANDARD_EXTENSIONS: tuple[str, ...] = (SECDNS_NS, RGP_NS)
"""IETF extension URIs implemented by the core codec, in login order."""

_OBJECTS: Mapping[str, str] = MappingProxyType(
    {"contact": CONTACT_NS, "domain": DOMAIN_NS, "host": HOST_NS}
)


def prefix_for(namespace: str) -> str | None:
    """Fixed prefix of a known namespace (``None`` for EPP); ``KeyError`` for unknown URIs."""
    return _URI_TO_PREFIX[namespace]


def qname(namespace: str, local: str) -> str:
    """lxml Clark notation ``{namespace}local``."""
    return f"{{{namespace}}}{local}"


def object_uri(object_type: str) -> str | None:
    """Object namespace of ``contact``, ``domain`` or ``host``; ``None`` for others (session)."""
    return _OBJECTS.get(object_type)


def object_uri_for_operation(operation: str) -> str | None:
    """Java ``EppObjectUris.forOperation``: namespace of an ``object:verb`` operation.

    Raises ``ValueError`` when the operation has no colon.
    """
    return object_uri(operation[: operation.index(":")])


def supported_object_uris(object_uris: AbstractSet[str]) -> tuple[str, ...]:
    """Standard object namespaces (contact, domain, host order) present in a greeting set."""
    return tuple(uri for uri in (CONTACT_NS, DOMAIN_NS, HOST_NS) if uri in object_uris)


def advertised_standard_extensions(extension_uris: AbstractSet[str]) -> tuple[str, ...]:
    """Java ``StandardExtensions.advertised``: secDNS and RGP if advertised, in that order."""
    return tuple(uri for uri in STANDARD_EXTENSIONS if uri in extension_uris)
