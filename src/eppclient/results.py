"""EPP results, replies and wire exchanges (Java ``EppResult``, ``EppReply``, ``EppWire*``)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Generic, TypeVar

from eppclient._compat import java_trim
from eppclient.errors import SessionStateError

if TYPE_CHECKING:
    from eppclient.profile import EppGreeting

__all__ = [
    "EppExtendedError",
    "EppMessageQueue",
    "EppPreparedRequest",
    "EppReply",
    "EppResult",
    "EppWireExchange",
    "EppWireGreeting",
    "code_ends_session",
    "code_is_success",
]

T = TypeVar("T")

_SENSITIVE = "<sensitive>"


def code_is_success(code: int) -> bool:
    """RFC 5730 success range 1000..1999."""
    return 1000 <= code < 2000


def code_ends_session(code: int) -> bool:
    """1500 (logout) or 25xx (the server closes the session)."""
    return code == 1500 or 2500 <= code < 2600


@dataclass(frozen=True, slots=True)
class EppExtendedError:
    """One offending element from a ``<value>`` or ``<extValue>`` of an EPP result.

    ``element`` is the qualified name as sent by the server, ``value`` its redacted text and
    ``reason`` the optional server explanation. ``None`` components become empty strings.
    """

    element: str = ""
    value: str = ""
    reason: str = ""

    def __post_init__(self) -> None:
        for name in ("element", "value", "reason"):
            if getattr(self, name) is None:
                object.__setattr__(self, name, "")


@dataclass(frozen=True, slots=True)
class EppResult:
    """One EPP result code, its server text and the elements the server rejected.

    Raises ``ValueError`` for a code outside 1000..2999.
    """

    code: int
    message: str = ""
    details: tuple[EppExtendedError, ...] = ()

    def __post_init__(self) -> None:
        if isinstance(self.code, bool) or not isinstance(self.code, int):
            raise ValueError(f"EPP result code must be an integer: {self.code!r}")
        if not 1000 <= self.code <= 2999:
            raise ValueError(f"Invalid EPP result code {self.code}")
        if self.message is None:
            object.__setattr__(self, "message", "")
        object.__setattr__(self, "details", tuple(self.details or ()))

    @property
    def success(self) -> bool:
        """Whether the code is in the RFC 5730 success range 1000..1999."""
        return code_is_success(self.code)

    @property
    def ends_session(self) -> bool:
        """Whether the code closes the session: 1500 (logout) or 25xx (server closes)."""
        return code_ends_session(self.code)


@dataclass(frozen=True, slots=True)
class EppMessageQueue:
    """RFC 5730 ``<msgQ>`` state attached to a response.

    ``count`` is clamped to 0; ``message_id`` and ``message`` are Java-trimmed and never ``None``;
    ``queued_at`` is ``None`` when absent or not a valid timestamp.
    """

    count: int = 0
    message_id: str = ""
    queued_at: datetime | None = None
    message: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "count", max(0, self.count))
        object.__setattr__(
            self, "message_id", "" if self.message_id is None else java_trim(self.message_id)
        )
        object.__setattr__(self, "message", "" if self.message is None else java_trim(self.message))

    @property
    def has_messages(self) -> bool:
        """True when the count is positive or a head message ID is present."""
        return self.count > 0 or self.message_id != ""


@dataclass(frozen=True, slots=True)
class EppReply(Generic[T]):
    """Typed response with redacted diagnostic XML only.

    ``data`` is the typed object data of a successful reply and ``None`` for a refusal or a
    session-level reply.

    Invariant: when ``additional_results`` is not empty, neither the primary result nor any
    additional one may be a success (a success may not appear together with errors).
    """

    result: EppResult
    data: T | None
    redacted_xml: str = field(default="", repr=False)
    additional_results: tuple[EppResult, ...] = ()
    message_queue: EppMessageQueue | None = None

    def __post_init__(self) -> None:
        if self.result is None:
            raise ValueError("result is required")
        if self.redacted_xml is None:
            object.__setattr__(self, "redacted_xml", "")
        additional = tuple(self.additional_results or ())
        object.__setattr__(self, "additional_results", additional)
        if additional and (self.result.success or any(item.success for item in additional)):
            raise ValueError("A successful EPP reply must have one result")

    def results(self) -> tuple[EppResult, ...]:
        """Every result in wire order, starting with the primary result."""
        return (self.result, *self.additional_results)

    @property
    def is_success(self) -> bool:
        """Whether the primary result is a success code (1000..1999), including pending 1001."""
        return self.result.success

    @property
    def ends_session(self) -> bool:
        """Whether any result closes the session (1500 or 25xx)."""
        return self.result.ends_session or any(
            item.ends_session for item in self.additional_results
        )

    @property
    def client_transaction_id(self) -> str:
        """``clTRID`` echoed by the server, or ``""`` when the reply has none."""
        from eppclient.xml import raw

        return raw.transaction_ids(self.redacted_xml)[0]

    @property
    def server_transaction_id(self) -> str:
        """``svTRID`` assigned by the server (keep it for audits), or ``""`` when absent."""
        from eppclient.xml import raw

        return raw.transaction_ids(self.redacted_xml)[1]


@dataclass(frozen=True, slots=True, repr=False)
class EppWireExchange(Generic[T]):
    """Exact XML sent and received in one exchange, with its typed reply.

    The XML is unredacted: keep it in memory and out of logs. ``repr`` hides it.
    """

    request_xml: str
    response_xml: str
    reply: EppReply[T]

    def with_redacted_request(self) -> EppWireExchange[T]:
        """Same exchange with credentials masked in the request."""
        from eppclient.xml.redact import redact

        return EppWireExchange(redact(self.request_xml), self.response_xml, self.reply)

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(request_xml={_SENSITIVE}, response_xml={_SENSITIVE}, "
            f"reply={self.reply!r})"
        )


@dataclass(frozen=True, slots=True, repr=False)
class EppWireGreeting:
    """Exact hello request and greeting XML, plus the parsed server capabilities."""

    request_xml: str
    response_xml: str
    greeting: EppGreeting

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(request_xml={_SENSITIVE}, response_xml={_SENSITIVE}, "
            f"greeting={self.greeting!r})"
        )


@dataclass(eq=False, repr=False)
class EppPreparedRequest(Generic[T]):
    """One XML request prepared for a specific authenticated session; it can be sent once.

    ``xml`` is the exact, unredacted request including its client transaction identifier.
    """

    _owner: object
    command: EppCommand[T]
    xml: str
    _sent: bool = field(default=False)

    def claim(self, client: object) -> None:
        """Marks the request as sent by ``client`` (identity-checked against the owner)."""
        if self._owner is not client:
            raise ValueError("Request belongs to another session")
        if self._sent:
            raise SessionStateError("Prepared request has already been sent")
        self._sent = True

    @property
    def sent(self) -> bool:
        """Whether the request was already claimed for sending."""
        return self._sent

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(command={self.command!r}, xml={_SENSITIVE}, sent={self._sent})"
        )


# Imported last on purpose, to avoid an import cycle with the commands package.
from eppclient.command.base import EppCommand
