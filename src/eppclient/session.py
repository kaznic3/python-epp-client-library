"""Opens a transport and freezes the selected profile before login (Java ``EppSessionFactory``)."""

from __future__ import annotations

from eppclient.client import EppClient
from eppclient.config import EppClientConfig
from eppclient.internal.transport import EppTransport
from eppclient.profile import ProfileRegistry, ProfileSelector
from eppclient.xml.greeting import parse_greeting

__all__ = ["EppSessionFactory", "open_session"]


def _registry_and_selector(
    registry: ProfileRegistry | None, selector: ProfileSelector | None
) -> tuple[ProfileRegistry, ProfileSelector]:
    """Java constructors: no arguments discover the profiles; a partial pair is refused."""
    if registry is None and selector is None:
        return ProfileRegistry.discover(), ProfileSelector()
    if registry is None or selector is None:
        raise TypeError("registry and selector must both be given")
    return registry, selector


def open_session(
    config: EppClientConfig,
    registry: ProfileRegistry | None = None,
    selector: ProfileSelector | None = None,
) -> EppClient:
    """Connects, reads the greeting and selects the pinned profile; login is a separate step.

    ``registry`` defaults to :meth:`ProfileRegistry.discover`. Raises ``ValueError`` if the
    configuration does not pin a profile (before any socket is opened),
    :class:`~eppclient.errors.ProfileSelectionError` if the greeting does not suit the
    profile, :class:`~eppclient.errors.TransportError` if connecting, TLS or reading the
    greeting fails, :class:`~eppclient.errors.DecodeError` if the greeting cannot be parsed.
    On any failure the connection is closed.
    """
    if config is None:
        raise TypeError("config")
    if config.profile is None:
        raise ValueError("Explicit server.profile is required before connecting")
    profiles, chooser = _registry_and_selector(registry, selector)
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
        self._registry, self._selector = _registry_and_selector(registry, selector)

    def open(self, config: EppClientConfig) -> EppClient:
        """See :func:`open_session`."""
        return open_session(config, self._registry, self._selector)
