"""RDAP client (Java ``RdapClient``): RFC 7480 HTTP usage, RFC 7482 queries, RFC 7484 bootstrap.

GET with ``Accept: application/rdap+json``, redirects followed by :class:`RdapHttp`, query paths
of RFC 7482 and the IANA bootstrap when no base URL is configured. Published data includes the
domain status and contact disclosure information available after EPP changes.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from typing import Any
from urllib.parse import quote, quote_plus

from epp_library import idn
from epp_library._compat import is_blank, java_trim
from epp_library.errors import SessionStateError
from epp_library.rdap import uris
from epp_library.rdap.bootstrap import IANA_DNS, RdapBootstrap
from epp_library.rdap.http import (
    MAX_REDIRECTS,
    MAX_RESPONSE_BYTES,
    MEDIA_TYPE,
    HttpSender,
    RdapHttp,
)
from epp_library.rdap.json_reader import Json

__all__ = ["MAX_REDIRECTS", "MAX_RESPONSE_BYTES", "MEDIA_TYPE", "RdapClient", "RdapResponse"]

_MAX_TIMEOUT = timedelta(days=1)


@dataclass(frozen=True, slots=True)
class RdapResponse:
    """One RDAP answer (Java ``RdapClient.Response``).

    :param uri: final URL of the answer after redirects
    :param status: HTTP status code returned by the server
    :param json: parsed JSON body, or ``None`` when the body is blank or not JSON
    :param body: raw response body as text
    """

    uri: str
    status: int
    json: Any
    body: str

    @property
    def found(self) -> bool:
        """``True`` for HTTP 200."""
        return self.status == 200


def _segment(value: str) -> str:
    """``URLEncoder.encode`` with ``+`` replaced by ``%20`` (``*`` kept, ``~`` escaped)."""
    if value is None:
        raise TypeError("handle")
    text = java_trim(value)
    if not text:
        raise ValueError("handle is required")
    return quote(text, safe="*").replace("~", "%7E")


def _query(value: str) -> str:
    """``URLEncoder.encode`` form encoding; ``*`` stays the wildcard."""
    if value is None:
        raise TypeError("pattern")
    text = java_trim(value)
    if not text:
        raise ValueError("search pattern is required")
    return quote_plus(text, safe="*").replace("~", "%7E")


class RdapClient:
    """Client for one RDAP service, or one that locates the service by bootstrap.

    :param base_url: RDAP service root such as ``https://rdap.nic.kz/``; ``None`` to bootstrap
    :param timeout: positive timeout of at most one day; a total redirect deadline in restricted
        mode
    :param same_origin_only: reject redirects to another HTTPS origin (needs ``base_url``)
    :param sender: network seam (:class:`~epp_library.rdap.http.UrllibSender` by default)
    :raises ValueError: if the URL or the timeout is invalid
    :raises TypeError: if the timeout is not a ``timedelta``
    """

    __slots__ = ("_base_url", "_bootstrap", "_transport")

    MEDIA_TYPE = MEDIA_TYPE
    MAX_RESPONSE_BYTES = MAX_RESPONSE_BYTES
    MAX_REDIRECTS = MAX_REDIRECTS
    Response = RdapResponse

    def __init__(
        self,
        base_url: str | None,
        timeout: timedelta,
        same_origin_only: bool = False,
        *,
        sender: HttpSender | None = None,
    ) -> None:
        if not isinstance(timeout, timedelta):
            raise TypeError("timeout")
        if timeout <= timedelta(0) or timeout > _MAX_TIMEOUT:
            raise ValueError("Timeout must be positive and at most one day")
        self._base_url = None if base_url is None else uris.service_base(base_url)
        if same_origin_only and self._base_url is None:
            raise ValueError("Restricted lookup requires an explicit base URL")
        self._transport = RdapHttp(timeout, self._base_url if same_origin_only else None, sender)
        self._bootstrap: RdapBootstrap | None = None

    @property
    def base_url(self) -> str | None:
        """Configured service root (ending with ``/``), or ``None`` when bootstrapping."""
        return self._base_url

    def domain(self, name: str) -> RdapResponse:
        """RFC 7482 3.1.3 domain lookup; a U-label name is sent in A-label form.

        :raises ValueError: if the name is invalid
        :raises OSError: if the request or the bootstrap fails, or no service covers the name
        """
        ascii_name = idn.normalize(name, "domain name")
        return self._get(self._base(ascii_name), "domain/" + ascii_name)

    def nameserver(self, name: str) -> RdapResponse:
        """RFC 7482 3.1.4 nameserver lookup.

        :raises ValueError: if the name is invalid
        :raises OSError: if the request or the bootstrap fails, or no service covers the name
        """
        ascii_name = idn.normalize(name, "nameserver")
        return self._get(self._base(ascii_name), "nameserver/" + ascii_name)

    def entity(self, handle: str) -> RdapResponse:
        """RFC 7482 3.1.5 entity (contact or registrar) lookup by URL-encoded handle.

        :raises SessionStateError: if no base URL is configured
        :raises ValueError: if the handle is blank
        :raises OSError: if the request fails
        """
        return self._get(self._configured_base(), "entity/" + _segment(handle))

    def help(self) -> RdapResponse:
        """RFC 7482 3.1.6 help: server policy and notices.

        :raises SessionStateError: if no base URL is configured
        :raises OSError: if the request fails
        """
        return self._get(self._configured_base(), "help")

    def search_domains(self, pattern: str) -> RdapResponse:
        """RFC 7482 3.2.1 domain search by name pattern such as ``example*.kz``.

        :raises SessionStateError: if no base URL is configured
        :raises ValueError: if the pattern is blank
        :raises OSError: if the request fails; many registries refuse searches
        """
        return self._get(self._configured_base(), "domains?name=" + _query(pattern))

    def _get(self, base: str, relative: str) -> RdapResponse:
        response = self._transport.request(uris.resolve(base, relative))
        json: Any
        try:
            json = None if is_blank(response.body) else Json.parse(response.body)
        except ValueError:
            json = None
        return RdapResponse(response.uri, response.status, json, response.body)

    def _base(self, ascii_name: str) -> str:
        if self._base_url is not None:
            return self._base_url
        if self._bootstrap is None:
            response = self._transport.request(IANA_DNS)
            if response.status != 200:
                raise OSError(f"IANA RDAP bootstrap returned HTTP {response.status}")
            self._bootstrap = RdapBootstrap.parse(response.body)
        urls = self._bootstrap.base_urls(ascii_name)
        if not urls:
            raise OSError(
                f"IANA bootstrap has no HTTPS RDAP service for {ascii_name}"
                "; set rdap.baseUrl to the registry RDAP address"
            )
        return urls[0]

    def _configured_base(self) -> str:
        if self._base_url is None:
            raise SessionStateError(
                "Entity, help and search queries need rdap.baseUrl (no bootstrap by handle)"
            )
        return self._base_url
