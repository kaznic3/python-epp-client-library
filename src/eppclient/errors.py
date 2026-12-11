"""Exception hierarchy of the EPP client.

Java mapping:

* ``EppClientException`` raised for transport failures -> :class:`TransportError`;
  raised because a reply cannot be decoded -> :class:`DecodeError`.
* ``EppWireDecodeException`` -> :class:`DecodeError` (carries both XML documents).
* ``ProfileSelectionException`` -> :class:`ProfileSelectionError`.
* ``IllegalStateException`` -> :class:`SessionStateError`.
* ``UnsupportedOperationException`` -> :class:`UnsupportedCommandError`.
* ``IllegalArgumentException`` -> the built-in :class:`ValueError`.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from eppclient.profile import ProfileSelectionReport
    from eppclient.results import EppMessageQueue

__all__ = [
    "DecodeError",
    "EppError",
    "ProfileSelectionError",
    "SessionStateError",
    "TransportError",
    "UnsupportedCommandError",
]

_DECODE_MESSAGE = "Cannot decode EPP response"


class EppError(Exception):
    """Base class of every failure raised by this library (except plain ``ValueError``)."""


class TransportError(EppError):
    """Connecting, TLS, writing or reading a frame failed; no valid EPP reply exists.

    A transport failure during an exchange closes the session: the stream position and the server
    state are unknown. Mutating commands must not be retried automatically.
    """


class DecodeError(EppError):
    """A server reply arrived but could not be decoded.

    The frame was read completely, so the client keeps the session open unless the reply's raw
    result code ends it (1500 or 25xx) or the failed command was login; check ``client.state``.

    ``request_xml`` and ``response_xml`` are the exact, unredacted documents (empty when unknown,
    for example for the greeting read while connecting). Keep them in memory and out of logs.
    """

    def __init__(
        self,
        message: str = _DECODE_MESSAGE,
        *,
        request_xml: str = "",
        response_xml: str = "",
    ) -> None:
        super().__init__(message)
        self.request_xml = request_xml
        self.response_xml = response_xml

    @classmethod
    def from_cause(cls, request_xml: str, response_xml: str, cause: BaseException) -> DecodeError:
        """Java ``EppWireDecodeException(request, response, cause)`` message rules."""
        reason = str(cause).strip()
        if isinstance(cause, DecodeError) and reason.startswith(_DECODE_MESSAGE):
            message = reason
        elif reason:
            message = f"{_DECODE_MESSAGE}: {reason}"
        else:
            message = _DECODE_MESSAGE
        return cls(message, request_xml=request_xml, response_xml=response_xml)

    def with_redacted_request(self) -> DecodeError:
        """Copy with the credentials masked in ``request_xml`` (Java ``withRedactedRequest``)."""
        from eppclient.xml.redact import redact

        request = redact(self.request_xml) if self.request_xml else ""
        copy = DecodeError(str(self), request_xml=request, response_xml=self.response_xml)
        copy.__cause__ = self.__cause__
        return copy

    @property
    def message_queue(self) -> EppMessageQueue | None:
        """Queue state read leniently from the raw response.

        For a poll request whose payload failed strict decoding it still gives the message ID
        needed for ``poll ack``. ``None`` when the response has no readable ``<msgQ>``.
        """
        from eppclient.xml import raw

        return raw.message_queue(self.response_xml)

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}({str(self)!r}, "
            "request_xml=<sensitive>, response_xml=<sensitive>)"
        )


class ProfileSelectionError(EppError):
    """Raised before login when no acceptable wire profile can be selected."""

    def __init__(self, report: ProfileSelectionReport) -> None:
        super().__init__(report.message)
        self.report = report


class SessionStateError(EppError):
    """The session is in the wrong state for the call, or its configuration forbids it."""


class UnsupportedCommandError(EppError):
    """The selected profile does not support the requested operation."""
