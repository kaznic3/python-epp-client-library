"""RFC 7484 bootstrap registry for domain names (Java ``RdapBootstrap``).

The longest matching label suffix of IANA's ``dns.json`` determines the service. Only HTTPS
services are eligible under the client's security policy.
"""

from __future__ import annotations

from dataclasses import dataclass

from epp_library._compat import utf16_len
from epp_library.rdap import uris
from epp_library.rdap.json_reader import Json

__all__ = ["IANA_DNS", "RdapBootstrap"]

IANA_DNS = "https://data.iana.org/rdap/dns.json"
"""IANA bootstrap file for domain names."""


@dataclass(frozen=True, slots=True)
class _Service:
    labels: tuple[str, ...]
    urls: tuple[str, ...]


class RdapBootstrap:
    """Parsed bootstrap registry; create it with :meth:`parse`."""

    __slots__ = ("_services",)

    IANA_DNS = IANA_DNS

    def __init__(self, services: tuple[_Service, ...]) -> None:
        self._services = services

    @classmethod
    def parse(cls, json: str) -> RdapBootstrap:
        """Reads an RFC 7484 bootstrap file; insecure or malformed service URLs are skipped.

        :raises ValueError: if the text is not valid JSON
        """
        root = Json.object(Json.parse(json))
        services: list[_Service] = []
        for entry in Json.array(root.get("services")):
            pair = Json.array(entry)
            if len(pair) < 2:
                continue
            labels = tuple(Json.string(value).lower() for value in Json.array(pair[0]))
            urls: list[str] = []
            for url in Json.array(pair[1]):
                try:
                    urls.append(uris.service_base(Json.string(url)))
                except ValueError:
                    # Insecure or malformed endpoints are excluded; plaintext fallback is disabled.
                    continue
            services.append(_Service(labels, tuple(urls)))
        return cls(tuple(services))

    def base_urls(self, ascii_domain: str) -> tuple[str, ...]:
        """HTTPS service roots for an A-label name; empty when no service covers it."""
        name = ascii_domain.lower()
        best_label: str | None = None
        best: tuple[str, ...] = ()
        for service in self._services:
            for label in service.labels:
                matches = name == label or name.endswith("." + label)
                if matches and (best_label is None or utf16_len(label) > utf16_len(best_label)):
                    best_label = label
                    best = service.urls
        return best
