"""One blocking EPP session: facade over transport, profile and codec (Java ``EppClient``).

Failure semantics (identical to Java):

* transport failure during an exchange -> :class:`TransportError`, the session is closed;
* reply received but not decodable -> :class:`DecodeError`, the session stays open unless the raw
  result code is 1500 or 25xx; for login the session is always closed;
* decoded reply that ends the session (1500/25xx) -> returned, the session is closed;
* ``logout`` always closes the session, whatever happens.

Mutating commands are never retried. Instances are not thread-safe.

Used as a context manager the client logs out on exit when the session is authenticated (as
``ftplib.FTP`` sends ``QUIT``), ignoring EPP failures, and always closes the transport.
"""

from __future__ import annotations

import contextlib
import enum
import logging
from collections.abc import Callable, Iterable
from types import TracebackType
from typing import Any, TypeVar, overload

from eppclient._compat import is_blank, utf16_len
from eppclient.command.base import EppCommand
from eppclient.config import EppClientConfig
from eppclient.errors import (
    DecodeError,
    EppError,
    SessionStateError,
    TransportError,
    UnsupportedCommandError,
)
from eppclient.internal.transport import FrameTransport
from eppclient.profile import (
    EppGreeting,
    Profile,
    ProfileSelectionReport,
)
from eppclient.results import (
    EppPreparedRequest,
    EppReply,
    EppWireExchange,
    EppWireGreeting,
    code_ends_session,
)
from eppclient.xml import raw, session_xml
from eppclient.xml.greeting import parse_greeting
from eppclient.xml.names import object_uri_for_operation
from eppclient.xml.raw_command import (
    MAX_REQUEST_XML_BYTES,
    require_response_type,
    validate_raw_command,
)
from eppclient.xml.redact import redact

__all__ = ["MAX_REQUEST_XML_BYTES", "EppClient", "SessionState"]

R = TypeVar("R")

_log = logging.getLogger(__name__)


class SessionState(enum.Enum):
    """Lifecycle state of a sequential EPP session."""

    CONNECTED = "CONNECTED"
    """Transport is open and login has not succeeded."""
    AUTHENTICATED = "AUTHENTICATED"
    """Login succeeded; object commands and logout are permitted."""
    CLOSED = "CLOSED"
    """Session is terminal and cannot be reused."""


class EppClient:
    """One EPP session. Create it with :func:`eppclient.session.open_session`."""

    MAX_REQUEST_XML_BYTES = MAX_REQUEST_XML_BYTES
    State = SessionState
    """Alias of :class:`SessionState` (Java nested ``EppClient.State``)."""

    def __init__(
        self,
        config: EppClientConfig,
        transport: FrameTransport,
        greeting: EppGreeting,
        profile: Profile,
        selection_report: ProfileSelectionReport,
    ) -> None:
        self._config = config
        self._transport = transport
        self._greeting = greeting
        self._profile = profile
        self._selection_report = selection_report
        self._state = SessionState.CONNECTED

    # ------------------------------------------------------------------------------ accessors

    @property
    def state(self) -> SessionState:
        """Current lifecycle state."""
        return self._state

    @property
    def greeting(self) -> EppGreeting:
        """Greeting captured when the session was opened; ``hello()`` does not replace it."""
        return self._greeting

    @property
    def profile(self) -> Profile:
        """Profile selected when the session was opened."""
        return self._profile

    @property
    def profile_version(self) -> str:
        """Version of the selected profile, such as ``v1``."""
        return self._profile.version

    @property
    def epp_version(self) -> str:
        return self._profile.epp_version

    @property
    def selection_report(self) -> ProfileSelectionReport:
        return self._selection_report

    @property
    def config(self) -> EppClientConfig:
        return self._config

    # ---------------------------------------------------------------------------------- login

    def login(self, new_password: str | None = None) -> EppReply[None]:
        """Authenticates; ``new_password`` (optional) is sent as ``<newPW>``.

        An ordinary refusal is returned as data. Raises ``ValueError`` for an invalid new password,
        :class:`SessionStateError` if not CONNECTED or credentials are missing,
        :class:`TransportError` / :class:`DecodeError` (the session is then closed).
        """
        return self.login_with_wire(new_password).reply

    def login_with_wire(self, new_password: str | None = None) -> EppWireExchange[None]:
        """Like :meth:`login`, keeping the exact XML (contains credentials: never persist it)."""
        self._require_state(SessionState.CONNECTED)
        if new_password is not None:
            self.validate_new_password(new_password, self._config.password)
        request = self._login_request(new_password)
        try:
            exchange = self._session_exchange_with_wire(request)
        except DecodeError as error:
            # Raised outside the except block so that no chained context keeps the raw XML.
            failure: DecodeError | None = error.with_redacted_request()
        else:
            failure = None
        if failure is not None:
            # Callers may display the failed request, so both passwords are masked (Java
            # withRedactedRequest). Whether the server authenticated this session is unknown;
            # force a fresh login.
            self._close_after_failure()
            raise failure
        self._accept(exchange.reply, "login")
        if exchange.reply.result.code == 1000:
            self._state = SessionState.AUTHENTICATED
        return exchange

    def password_change_preview(self, new_password: str) -> str:
        """Redacted login XML for a prospective password change; nothing is sent."""
        self._require_open()
        self.validate_new_password(new_password, self._config.password)
        return redact(self._login_request(new_password))

    def _login_request(self, new_password: str | None) -> str:
        if is_blank(self._config.login) or is_blank(self._config.password):
            raise SessionStateError("Login and password are required")
        greeting = self._greeting
        object_uris = _distinct(
            uri for uri in self._profile.login_object_uris(greeting) if uri in greeting.object_uris
        )
        if not object_uris:
            raise SessionStateError("Selected profile has no object URIs supported by the server")
        extension_uris = _distinct(
            uri
            for uri in self._profile.login_extension_uris(greeting)
            if uri in greeting.extension_uris
        )
        language = "en" if "en" in greeting.languages else sorted(greeting.languages)[0]
        return session_xml.login(
            self._config.login,
            self._config.password,
            object_uris,
            extension_uris,
            language,
            new_password=new_password,
        )

    @staticmethod
    def validate_new_password(new_password: str | None, current_password: str) -> None:
        """Nonblank, 6..16 UTF-16 code units, different from the current password."""
        if (
            new_password is None
            or is_blank(new_password)
            or utf16_len(new_password) < 6
            or utf16_len(new_password) > 16
        ):
            raise ValueError("New password must be 6..16 characters (RFC 5730 pwType)")
        if new_password == current_password:
            raise ValueError("New password equals the current one")

    # ---------------------------------------------------------------------------------- hello

    def hello_request_xml(self) -> str:
        """The hello XML used by this profile; nothing is sent."""
        return self._profile.hello_request()

    def hello(self) -> EppGreeting:
        """Requests a fresh greeting without replacing the original session capabilities."""
        return self.hello_with_wire().greeting

    def hello_with_wire(self) -> EppWireGreeting:
        """Hello exchange with the exact XML and the parsed greeting.

        A transport failure closes the session; an undecodable greeting keeps it open.
        """
        self._require_open()
        request = self._profile.hello_request()
        return self._exchange(
            request, lambda response: EppWireGreeting(request, response, parse_greeting(response))
        )

    # ------------------------------------------------------------------------------- commands

    def execute(
        self,
        command: EppCommand[R],
        redacted_request_observer: Callable[[str], None] | None = None,
    ) -> EppReply[R]:
        """Validates, encodes and sends a typed command; a refusal is returned as data.

        The observer (optional) receives the redacted request after validation and encoding; if
        it raises, nothing is sent. Raises :class:`UnsupportedCommandError`,
        :class:`SessionStateError`, ``ValueError`` before sending; :class:`TransportError`
        (session closed) or :class:`DecodeError` (session open unless the reply ends it) after.
        """
        self._require_state(SessionState.AUTHENTICATED)
        self._validate(command)
        codec = self._profile.codec
        request = codec.marshal(command, self._greeting)
        if redacted_request_observer is not None:
            redacted_request_observer(redact(request))
        reply: EppReply[R] = self._exchange(
            request, lambda response: codec.unmarshal(response, command, self._greeting)
        )
        return self._accept(reply, command.operation)

    def prepare(self, command: EppCommand[R]) -> EppPreparedRequest[R]:
        """Encodes a command once; the XML (with its clTRID) is exactly what will be sent."""
        self._require_state(SessionState.AUTHENTICATED)
        self._validate(command)
        xml = self._profile.codec.marshal(command, self._greeting)
        return EppPreparedRequest(self, command, xml)

    def execute_prepared(self, prepared: EppPreparedRequest[R]) -> EppWireExchange[R]:
        """Sends a request prepared by this client, once; returns the unredacted exchange."""
        self._require_state(SessionState.AUTHENTICATED)
        if prepared is None:
            raise TypeError("prepared")
        prepared.claim(self)
        request = prepared.xml
        codec = self._profile.codec
        result: EppWireExchange[R] = self._exchange(
            request,
            lambda response: EppWireExchange(
                request, response, codec.unmarshal(response, prepared.command, self._greeting)
            ),
        )
        self._accept(result.reply, prepared.command.operation)
        return result

    @overload
    def execute_raw_xml(
        self, xml: str, response_type_command: None = None
    ) -> EppWireExchange[None]: ...

    @overload
    def execute_raw_xml(
        self, xml: str, response_type_command: EppCommand[R]
    ) -> EppWireExchange[R]: ...

    def execute_raw_xml(
        self, xml: str, response_type_command: EppCommand[Any] | None = None
    ) -> EppWireExchange[Any]:
        """Sends a complete EPP command document unchanged.

        Without ``response_type_command`` the reply is decoded at session level (result codes
        only; object data stays in ``response_xml``). With it, the command must have the same
        operation as the XML and is used only to decode the reply. Raises ``ValueError`` if the
        XML is not a single safe EPP command or does not match the response type.
        """
        self._require_state(SessionState.AUTHENTICATED)
        operation = validate_raw_command(xml)
        if response_type_command is None:
            result: EppWireExchange[Any] = self._session_exchange_with_wire(xml)
        else:
            self._validate(response_type_command)
            require_response_type(operation, response_type_command)
            codec = self._profile.codec
            command = response_type_command
            result = self._exchange(
                xml,
                lambda response: EppWireExchange(
                    xml, response, codec.unmarshal(response, command, self._greeting)
                ),
            )
        self._accept(result.reply, "raw XML")
        return result

    def preview(self, command: EppCommand[Any]) -> str:
        """Redacted sample of the request; nothing is sent (execute uses a fresh clTRID)."""
        self._require_open()
        self._validate(command)
        return redact(self._profile.codec.marshal(command, self._greeting))

    def _validate(self, command: EppCommand[Any]) -> None:
        if command is None:
            raise TypeError("command")
        operation = command.operation
        if operation not in self._profile.supported_operations:
            raise UnsupportedCommandError(
                f"Profile {self._profile.version} does not support {operation}"
            )
        object_uri = object_uri_for_operation(operation)
        if object_uri is not None and object_uri not in self._greeting.object_uris:
            raise SessionStateError(f"Server does not advertise {object_uri} for {operation}")
        self._profile.validate(command)

    # --------------------------------------------------------------------------------- logout

    def logout(self) -> EppReply[None]:
        """Ends the session; the transport is closed afterwards even when logout fails."""
        return self.logout_with_wire().reply

    def logout_with_wire(self) -> EppWireExchange[None]:
        """Logout keeping the exact XML; the session always closes afterwards."""
        self._require_state(SessionState.AUTHENTICATED)
        try:
            result = self._session_exchange_with_wire(session_xml.logout())
            self._accept(result.reply, "logout")
            return result
        finally:
            self.close()

    # ------------------------------------------------------------------------------- exchange

    def _session_exchange_with_wire(self, request: str) -> EppWireExchange[None]:
        codec = self._profile.codec
        return self._exchange(
            request,
            lambda response: EppWireExchange(request, response, codec.unmarshal_session(response)),
        )

    def _exchange(self, request: str, reader: Callable[[str], R]) -> R:
        """Sends one frame and decodes its answer (see the module docstring for failures)."""
        try:
            response = self._transport.exchange(request)
        except TransportError:
            self._close_after_failure()
            raise
        except Exception as error:
            self._close_after_failure()
            raise TransportError(f"EPP transport failed: {error}") from error
        except BaseException:
            # KeyboardInterrupt and the like mid-exchange leave the stream position unknown: a
            # later command could read this command's late reply. Close instead of desyncing.
            self._close_after_failure()
            raise
        try:
            return reader(response)
        except Exception as error:
            failure = DecodeError.from_cause(request, response, error)
            self._close_if_session_ended(response)
            raise failure from error

    def _close_if_session_ended(self, response: str) -> None:
        if any(code_ends_session(code) for code in raw.result_codes(response)):
            self._close_after_failure()

    def _accept(self, reply: EppReply[R], operation: str) -> EppReply[R]:
        if _log.isEnabledFor(logging.DEBUG):
            _log.debug(
                "EPP %s: %d %s (svTRID %s)",
                operation,
                reply.result.code,
                reply.result.message,
                reply.server_transaction_id or "-",
            )
        if reply.ends_session:
            self.close()
        return reply

    def _close_after_failure(self) -> None:
        # The original failure is more important than a failure to close.
        with contextlib.suppress(Exception):
            self.close()

    def _require_open(self) -> None:
        if self._state is SessionState.CLOSED:
            raise SessionStateError("EPP session is closed")

    def _require_state(self, required: SessionState) -> None:
        if self._state is not required:
            raise SessionStateError(f"Required state {required.value}, current {self._state.value}")

    # ---------------------------------------------------------------------------------- close

    def close(self) -> None:
        """Closes the transport without sending logout; repeated calls have no effect."""
        if self._state is SessionState.CLOSED:
            return
        self._state = SessionState.CLOSED
        self._transport.close()

    def __enter__(self) -> EppClient:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Logs out an authenticated session (unless interrupted), then closes the transport."""
        try:
            if self._state is SessionState.AUTHENTICATED and (
                exc is None or isinstance(exc, Exception)
            ):
                with contextlib.suppress(EppError):
                    self.logout()
        finally:
            self.close()

    def __repr__(self) -> str:
        return (
            f"<{type(self).__name__} host={self._config.host!r} port={self._config.port} "
            f"profile={self._profile.version} "
            f"state={self._state.name}>"
        )


def _distinct(values: Iterable[str]) -> list[str]:
    result: list[str] = []
    for value in values:
        if value not in result:
            result.append(value)
    return result
