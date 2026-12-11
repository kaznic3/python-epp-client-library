"""Common bases of every typed EPP command and command extension."""

from __future__ import annotations

from dataclasses import fields
from typing import Any, ClassVar, Generic, TypeVar

__all__ = ["CommandExtension", "EppCommand"]

MASK = "***"

ResultT_co = TypeVar("ResultT_co", covariant=True)


class EppCommand(Generic[ResultT_co]):
    """Immutable, profile-independent EPP command (Java ``EppCommand<R>``).

    The type parameter is the type of ``EppReply.data`` of a successful reply, so
    ``client.execute(DomainInfo("example.kz"))`` is an ``EppReply[DomainInfoResult]``.

    Concrete commands are frozen dataclasses. ``operation`` is the stable wire operation in
    ``object:verb`` form, identical to the Java ``@EppOperation`` value (``"domain:create"``,
    ``"session:poll"``). Validation and normalisation happen in ``__post_init__`` and raise
    :class:`ValueError`.

    ``mutating`` is a class-level flag: ``False`` only for the read-only ``check`` and ``info``
    operations, ``True`` for everything else (create, update, delete, renew, every transfer
    operation and ``session:poll``). It is deliberately conservative because it cannot look at
    the instance; :attr:`is_mutating` refines it per instance (a transfer ``query`` and a poll
    ``request`` change nothing on the server). Mutating commands are never retried.
    """

    __slots__ = ()

    operation: ClassVar[str]
    mutating: ClassVar[bool]

    @property
    def object_type(self) -> str:
        """The part of :attr:`operation` before the colon: ``domain``, ``contact``, ``session``."""
        return self.operation.partition(":")[0]

    @property
    def is_mutating(self) -> bool:
        """Whether this particular command may change server state."""
        return self.mutating


class CommandExtension:
    """Marker base for data of one EPP ``<extension>`` element attached to a command.

    Standard extensions (secDNS, RGP) live in the core; registry extensions are defined by profile
    modules. The selected profile's codec decides whether it can encode a given extension.
    """

    __slots__ = ()


def masked_repr(value: Any, masked: frozenset[str], mask: str = MASK) -> str:
    """Dataclass-style ``repr`` that prints ``mask`` instead of secret field values.

    Fields whose names start with an underscore are left out.
    """
    parts = [
        f"{item.name}={mask if item.name in masked else repr(getattr(value, item.name))}"
        for item in fields(value)
        if not item.name.startswith("_")
    ]
    return f"{type(value).__name__}({', '.join(parts)})"
