"""HTTP exchange with bounded bodies and explicit HTTPS redirect handling (Java ``RdapHttp``).

The network part is a replaceable :class:`HttpSender`: one GET without following redirects. The
default :class:`UrllibSender` uses :mod:`urllib.request` with redirects disabled, certificate
verification on, ``Accept-Encoding: identity`` and a body limit enforced while reading.
:class:`RdapHttp` follows 301/302/303/307/308 itself (HTTPS only, at most five, loop detection) and,
for a restricted origin, keeps every hop on that origin within one total deadline.
"""

from __future__ import annotations

import http.client
import re
import ssl
import time
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Protocol
from urllib.parse import quote

from epp_library.rdap import uris

__all__ = [
    "MAX_REDIRECTS",
    "MAX_RESPONSE_BYTES",
    "MEDIA_TYPE",
    "HttpReply",
    "HttpRequest",
    "HttpSender",
    "RdapHttp",
    "RdapHttpResponse",
    "UrllibSender",
]

MEDIA_TYPE = "application/rdap+json"
"""Media type sent in the Accept header."""

MAX_RESPONSE_BYTES = 8 * 1024 * 1024
"""Largest response body read, 8 MiB."""

MAX_REDIRECTS = 5
"""Largest number of redirects followed for one request."""

_REDIRECTS = frozenset({301, 302, 303, 307, 308})
_CHUNK = 64 * 1024
_NON_ASCII = re.compile(r"[^\x00-\x7f]+")


@dataclass(frozen=True, slots=True)
class HttpRequest:
    """One GET handed to an :class:`HttpSender`.

    :param url: absolute URL
    :param headers: request headers in order
    :param timeout: socket timeout in seconds
    :param deadline: :func:`time.monotonic` instant by which the body must be read, or ``None``
    :param max_body_bytes: bytes the sender may read before failing
    """

    url: str
    headers: tuple[tuple[str, str], ...]
    timeout: float
    deadline: float | None = None
    max_body_bytes: int = MAX_RESPONSE_BYTES


@dataclass(frozen=True, slots=True)
class HttpReply:
    """Status, headers and raw body of one HTTP response (redirects are not followed)."""

    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes

    def header(self, name: str) -> str | None:
        """First value of a header, compared ignoring case, or ``None``."""
        wanted = name.lower()
        return next((value for key, value in self.headers if key.lower() == wanted), None)


class HttpSender(Protocol):
    """Performs one GET without following redirects; raises :class:`OSError` on failure."""

    def __call__(self, request: HttpRequest) -> HttpReply: ...


@dataclass(frozen=True, slots=True)
class RdapHttpResponse:
    """Final answer after redirects: its URL, status, headers and UTF-8 decoded body."""

    uri: str
    status: int
    headers: tuple[tuple[str, str], ...]
    body: str


class _KeepStatus(urllib.request.HTTPErrorProcessor):
    """Returns every response as is: no HTTPError for 4xx/5xx, so redirects are never followed."""

    def http_response(self, request: Any, response: Any) -> Any:
        return response

    https_response = http_response


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _socket_of(response: Any) -> Any:
    """Underlying socket of an ``http.client.HTTPResponse``, when reachable."""
    raw = getattr(getattr(response, "fp", None), "raw", None)
    return getattr(raw, "_sock", None)


def _read_limited(response: Any, limit: int, deadline: float | None) -> bytes:
    body = bytearray()
    sock = _socket_of(response) if deadline is not None else None
    while True:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("RDAP total deadline exceeded")
            # http.client closes the socket once the body is complete; read1 then returns b"".
            if sock is not None and not response.isclosed():
                sock.settimeout(remaining)
        chunk = response.read1(_CHUNK)
        if not chunk:
            return bytes(body)
        body += chunk
        if len(body) > limit:
            raise OSError(f"RDAP response body exceeds {limit} bytes")


class UrllibSender:
    """:class:`HttpSender` over :mod:`urllib.request`: no redirects, verified TLS, bounded body."""

    __slots__ = ("_opener",)

    def __init__(self, context: ssl.SSLContext | None = None) -> None:
        self._opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=context or ssl.create_default_context()),
            _KeepStatus(),
            _NoRedirect(),
        )

    def __call__(self, request: HttpRequest) -> HttpReply:
        # The request line must be ASCII; java.net.URI.toASCIIString escapes "other" chars too.
        url = _NON_ASCII.sub(lambda match: quote(match.group(), safe=""), request.url)
        prepared = urllib.request.Request(url, headers=dict(request.headers), method="GET")
        try:
            with self._opener.open(prepared, timeout=request.timeout) as response:
                status = int(response.status)
                headers = tuple((str(key), str(value)) for key, value in response.headers.items())
                body = _read_limited(response, request.max_body_bytes, request.deadline)
        except http.client.HTTPException as error:
            raise OSError(f"RDAP HTTP exchange failed: {error!r}") from error
        return HttpReply(status, headers, body)


class RdapHttp:
    """HTTPS GET with manual redirects; every path, bootstrap included, shares the byte limit.

    :param timeout: per-request timeout, or the total deadline when ``origin`` is set
    :param origin: restrict every hop to this HTTPS origin and apply one total deadline
    :param sender: network seam; :class:`UrllibSender` by default
    :param clock: monotonic clock in seconds (tests)
    """

    __slots__ = ("_clock", "_origin", "_sender", "_timeout")

    def __init__(
        self,
        timeout: timedelta,
        origin: str | None = None,
        sender: HttpSender | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._timeout = timeout.total_seconds()
        self._origin = origin
        self._sender: HttpSender = sender if sender is not None else UrllibSender()
        self._clock = clock

    def request(self, initial: str) -> RdapHttpResponse:
        """GETs a URL, following up to :data:`MAX_REDIRECTS` HTTPS redirects.

        :raises ValueError: if the initial URL is not HTTPS
        :raises OSError: on network failure, redirect policy violation or an oversized body
        :raises TimeoutError: when the total deadline of a restricted origin is exceeded
        """
        uri = uris.require_https(initial)
        deadline = self._clock() + self._timeout
        visited: set[str] = set()
        redirects = 0
        while True:
            key = uris.identity(uri)
            if key in visited:
                raise OSError("RDAP redirect loop")
            visited.add(key)
            if self._origin is not None and not uris.same_origin(self._origin, uri):
                raise OSError("RDAP redirect leaves the configured HTTPS origin")
            remaining = deadline - self._clock()
            if self._origin is not None and remaining <= 0:
                raise TimeoutError("RDAP total deadline exceeded")
            reply = self._sender(
                HttpRequest(
                    url=uri,
                    headers=(
                        ("Accept", MEDIA_TYPE + ", application/json"),
                        ("Accept-Encoding", "identity"),
                    ),
                    timeout=self._timeout if self._origin is None else remaining,
                    deadline=None if self._origin is None else deadline,
                )
            )
            if self._origin is not None and self._clock() > deadline:
                raise TimeoutError("RDAP total deadline exceeded")
            if len(reply.body) > MAX_RESPONSE_BYTES:
                raise OSError(f"RDAP response body exceeds {MAX_RESPONSE_BYTES} bytes")
            if reply.status not in _REDIRECTS:
                return RdapHttpResponse(
                    uri, reply.status, reply.headers, reply.body.decode("utf-8", "replace")
                )
            if redirects >= MAX_REDIRECTS:
                raise OSError(f"RDAP exceeded {MAX_REDIRECTS} redirects")
            location = reply.header("Location")
            if location is None:
                raise OSError("RDAP redirect has no Location")
            try:
                uri = uris.require_https(uris.resolve(uri, location))
            except ValueError as error:
                raise OSError("RDAP redirect must use a valid HTTPS URL") from error
            redirects += 1
