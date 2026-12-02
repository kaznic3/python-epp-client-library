"""Opens a transport and freezes the selected profile before login (Java ``EppSessionFactory``)."""

from __future__ import annotations

from epp_library.client import EppClient
from epp_library.config import EppClientConfig
from epp_library.profile import ProfileRegistry, ProfileSelector
from epp_library.transport import EppTransport
from epp_library.xml.greeting import parse_greeting

__all__ = ["EppSessionFactory", "open_session"]


def open_session(
    config: EppClientConfig,
    registry: ProfileRegistry | None = None,
    selector: ProfileSelector | None = None,
) -> EppClient:
    """Connects, reads the greeting and selects the pinned profile; login is a separate step.

    ``registry`` defaults to :meth:`ProfileRegistry.discover`. Raises ``ValueError`` if the
    configuration does not pin a profile (before any socket is opened),
    :class:`~epp_library.errors.ProfileSelectionError` if the greeting does not suit the profile,
    :class:`~epp_library.errors.TransportError` if connecting, TLS or reading the greeting fails,
    :class:`~epp_library.errors.DecodeError` if the greeting cannot be parsed. On any failure the
    connection is closed.
    """
    if config is None:
        raise TypeError("config")
    if config.profile.automatic:
        raise ValueError("Explicit server.profile is required before connecting")
    profiles = registry if registry is not None else ProfileRegistry.discover()
    chooser = selector if selector is not None else ProfileSelector()
    transport, greeting_xml = EppTransport.open(config)
    try:
        greeting = parse_greeting(greeting_xml)
        selection = chooser.select(greeting, profiles, config.profile)
        return EppClient(config, transport, greeting, selection.profile, selection.report)
    except BaseException:
        transport.close()
        raise


class EppSessionFactory:
    """Reusable factory bound to a registry and selector (Java ``EppSessionFactory``)."""

    __slots__ = ("_registry", "_selector")

    def __init__(
        self, registry: ProfileRegistry | None = None, selector: ProfileSelector | None = None
    ) -> None:
        self._registry = registry if registry is not None else ProfileRegistry.discover()
        self._selector = selector if selector is not None else ProfileSelector()

    def open(self, config: EppClientConfig) -> EppClient:
        """See :func:`open_session`."""
        return open_session(config, self._registry, self._selector)
