"""Exact public lookups in .KZ and .ҚАЗ with allowlisted fields (Java ``PublicDomainLookup``).

Registrant contacts, identifiers and raw protocol bodies are deliberately absent from
:class:`PublicDomainRecord`, the model shared by the lookup screen and the WHOIS gateway.
"""

from __future__ import annotations

import enum
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from epp_library import idn
from epp_library._compat import java_trim, parse_instant
from epp_library.commands import DsData
from epp_library.rdap import uris
from epp_library.rdap.client import RdapClient, RdapResponse
from epp_library.rdap.json_reader import Json

__all__ = [
    "REGISTRY_BASE",
    "DomainLookupResult",
    "DomainLookupStatus",
    "LookupTransport",
    "PublicDomainDs",
    "PublicDomainEvent",
    "PublicDomainLookup",
    "PublicDomainRecord",
]

REGISTRY_BASE = "https://rdap.nic.kz/"
"""Default operator-configurable registry source."""

_MAX_TEXT_CODE_POINTS = 1024
_HEX = re.compile(r"[0-9a-fA-F]+")
_JAVA_INT = re.compile(r"[+-]?\d+")


class DomainLookupStatus(enum.Enum):
    """Distinct lookup outcomes; ``NOT_FOUND`` does not establish registration availability."""

    FOUND = "FOUND"
    """A valid public domain record was returned."""
    NOT_FOUND = "NOT_FOUND"
    """The public endpoint returned HTTP 404."""
    RATE_LIMITED = "RATE_LIMITED"
    """The public endpoint returned HTTP 429."""
    UNAVAILABLE = "UNAVAILABLE"
    """The endpoint could not be reached or returned another unsuccessful status."""
    INVALID_RESPONSE = "INVALID_RESPONSE"
    """HTTP 200 did not contain a valid matching domain record."""
    INVALID_QUERY = "INVALID_QUERY"
    """Input is not one domain in the configured zones."""


@dataclass(frozen=True, slots=True)
class PublicDomainEvent:
    """Published domain event (Java ``PublicDomainRecord.Event``)."""

    action: str
    date: datetime


@dataclass(frozen=True, slots=True)
class PublicDomainDs:
    """Published delegation signer record (Java ``PublicDomainRecord.Ds``)."""

    key_tag: int
    algorithm: int
    digest_type: int
    digest: str


@dataclass(frozen=True, slots=True)
class PublicDomainRecord:
    """Allowlisted public domain data.

    :param ascii_name: normalised A-label domain name
    :param unicode_name: display name derived from ``ascii_name``
    :param statuses: published domain statuses
    :param events: published, parseable domain events
    :param nameservers: published normalised nameserver names, duplicates removed
    :param delegation_signed: published DNSSEC flag, or ``None`` when absent
    :param ds_data: published DS records
    :param registrar_name: published name of the entity with the registrar role, or ``""``
    :param registrar_id: published registrar handle, or ``""``
    :param source: URL from which the public data was obtained
    :param fetched_at: instant when this answer was received (UTC)
    """

    ascii_name: str
    unicode_name: str
    statuses: tuple[str, ...]
    events: tuple[PublicDomainEvent, ...]
    nameservers: tuple[str, ...]
    delegation_signed: bool | None
    ds_data: tuple[PublicDomainDs, ...]
    registrar_name: str
    registrar_id: str
    source: str
    fetched_at: datetime

    Event = PublicDomainEvent
    Ds = PublicDomainDs

    def __post_init__(self) -> None:
        for name in ("statuses", "events", "nameservers", "ds_data"):
            object.__setattr__(self, name, tuple(getattr(self, name)))


@dataclass(frozen=True, slots=True)
class DomainLookupResult:
    """Public lookup outcome without a raw response or registrant data.

    :param status: outcome independent of EPP registration availability
    :param domain: record for ``FOUND``, otherwise ``None``
    :param source: queried public endpoint
    :param fetched_at: time of this attempt (UTC)
    """

    status: DomainLookupStatus
    domain: PublicDomainRecord | None
    source: str
    fetched_at: datetime

    Status = DomainLookupStatus


class LookupTransport(Protocol):
    """Obtains one exact domain response for a validated A-label name.

    Implementations must keep the configured HTTPS origin and a bounded request deadline, and
    raise :class:`OSError` on transport failure.
    """

    def __call__(self, ascii_name: str, /) -> RdapResponse: ...


def _is_iso_control(code_point: int) -> bool:
    """``Character.isISOControl``: U+0000..U+001F and U+007F..U+009F."""
    return code_point <= 0x1F or 0x7F <= code_point <= 0x9F


def _now() -> datetime:
    return datetime.now(UTC)


class PublicDomainLookup:
    """Exact public lookup through a configured HTTPS source.

    :param base: explicit HTTPS RDAP service root
    :param source: a ``timedelta`` builds a same-origin :class:`RdapClient` with one total
        deadline (redirects included); otherwise an injected :class:`LookupTransport`
    :param clock: source of the ``fetched_at`` instants (tests)
    :raises ValueError: if the base URL or the timeout is invalid
    """

    __slots__ = ("_base", "_clock", "_transport")

    REGISTRY_BASE = REGISTRY_BASE

    def __init__(
        self,
        base: str,
        source: timedelta | LookupTransport,
        *,
        clock: Callable[[], datetime] = _now,
    ) -> None:
        if base is None:
            raise TypeError("base")
        if source is None:
            raise TypeError("transport")
        transport: LookupTransport
        if isinstance(source, timedelta):
            transport = RdapClient(base, source, True).domain
        else:
            transport = source
        self._base = uris.service_base(base)
        self._transport = transport
        self._clock = clock

    @staticmethod
    def normalize(value: str | None) -> str:
        """Normalises an exact domain, rejecting URLs, controls, wildcards and other zones.

        :returns: canonical A-label name in ``kz`` or ``xn--80ao21a``
        :raises ValueError: for invalid input
        """
        if value is None or any(_is_iso_control(ord(char)) for char in value):
            raise ValueError("Требуется доменное имя без управляющих символов")
        name = idn.normalize(java_trim(value), "domain name")
        if not idn.is_within(name, "kz") and not idn.is_within(name, "xn--80ao21a"):
            raise ValueError("Поиск поддерживает только .KZ и .ҚАЗ")
        return name

    def lookup(self, value: str | None) -> DomainLookupResult:
        """Obtains only public, allowlisted domain data; transport failures stay distinct from 404.

        Never raises for bad input, transport failures or bad responses: each is an outcome.
        """
        try:
            name = self.normalize(value)
        except ValueError:
            return DomainLookupResult(
                DomainLookupStatus.INVALID_QUERY, None, self._base, self._clock()
            )
        source = uris.resolve(self._base, "domain/" + name)
        fetched = self._clock()
        try:
            response = self._transport(name)
            fetched = self._clock()
            if response.status == 404:
                return DomainLookupResult(DomainLookupStatus.NOT_FOUND, None, source, fetched)
            if response.status == 429:
                return DomainLookupResult(DomainLookupStatus.RATE_LIMITED, None, source, fetched)
            if response.status != 200:
                return DomainLookupResult(DomainLookupStatus.UNAVAILABLE, None, source, fetched)
            record = _project(name, response.json, source, fetched)
            return DomainLookupResult(DomainLookupStatus.FOUND, record, source, fetched)
        except OSError:
            return DomainLookupResult(DomainLookupStatus.UNAVAILABLE, None, source, fetched)
        except Exception:
            return DomainLookupResult(DomainLookupStatus.INVALID_RESPONSE, None, source, fetched)


def _text(value: Any) -> str:
    """Strings only; ISO controls removed, at most 1024 code points, then Java-trimmed.

    Upstream strings cannot introduce WHOIS fields or terminal control sequences.
    """
    if not isinstance(value, str):
        return ""
    kept: Iterable[str] = (char for char in value if not _is_iso_control(ord(char)))
    limited: list[str] = []
    for char in kept:
        if len(limited) == _MAX_TEXT_CODE_POINTS:
            break
        limited.append(char)
    return java_trim("".join(limited))


def _integer(value: Any, maximum: int) -> int:
    """``Integer.parseInt(String.valueOf(value))`` with a ``0..maximum`` range check."""
    text = "null" if value is None else Json.string(value)
    if not _JAVA_INT.fullmatch(text):
        raise ValueError(f"For input string: {text!r}")
    number = int(text)
    if number < 0 or number > maximum:
        raise ValueError("Invalid DS number")
    return number


def _project(name: str, json: Any, source: str, at: datetime) -> PublicDomainRecord:
    root = Json.object(json)
    if root.get("objectClassName") != "domain":
        raise ValueError("Expected domain object")
    supplied = _text(root.get("ldhName")) or _text(root.get("unicodeName"))
    if name != PublicDomainLookup.normalize(supplied):
        raise ValueError("Response domain does not match query")
    statuses = [text for text in map(_text, Json.array(root.get("status"))) if text]
    events: list[PublicDomainEvent] = []
    for event in Json.array(root.get("events")):
        item = Json.object(event)
        action = _text(item.get("eventAction"))
        if not action:
            continue
        try:
            events.append(PublicDomainEvent(action, parse_instant(_text(item.get("eventDate")))))
        except Exception:
            # An absent or malformed date must not become an invented event.
            continue
    nameservers: dict[str, None] = {}
    for item in Json.array(root.get("nameservers")):
        host = _text(Json.object(item).get("ldhName")) or _text(
            Json.object(item).get("unicodeName")
        )
        if host:
            nameservers[idn.normalize(host, "nameserver")] = None
    registrar_name = ""
    registrar_id = ""
    for item in Json.array(root.get("entities")):
        entity = Json.object(item)
        if "registrar" not in Json.array(entity.get("roles")):
            continue
        registrar_id = _text(entity.get("handle"))
        vcard = Json.array(entity.get("vcardArray"))
        if len(vcard) > 1:
            for prop in Json.array(vcard[1]):
                parts = Json.array(prop)
                if len(parts) >= 4 and isinstance(parts[0], str) and parts[0] == "fn":
                    registrar_name = _text(parts[3])
        break
    dns = Json.object(root.get("secureDNS"))
    signed = dns.get("delegationSigned")
    records: list[PublicDomainDs] = []
    for item in Json.array(dns.get("dsData")):
        ds = Json.object(item)
        tag = _integer(ds.get("keyTag"), 65535)
        algorithm = _integer(ds.get("algorithm"), 255)
        digest_type = _integer(ds.get("digestType"), 255)
        digest = _text(ds.get("digest"))
        if not _HEX.fullmatch(digest) or len(digest) % 2:
            raise ValueError("Invalid DS digest")
        validated = DsData(tag, algorithm, digest_type, digest)
        records.append(
            PublicDomainDs(
                validated.key_tag, validated.algorithm, validated.digest_type, validated.digest
            )
        )
    return PublicDomainRecord(
        ascii_name=name,
        unicode_name=idn.to_unicode(name),
        statuses=tuple(statuses),
        events=tuple(events),
        nameservers=tuple(nameservers),
        delegation_signed=signed if isinstance(signed, bool) else None,
        ds_data=tuple(records),
        registrar_name=registrar_name,
        registrar_id=registrar_id,
        source=source,
        fetched_at=at,
    )
