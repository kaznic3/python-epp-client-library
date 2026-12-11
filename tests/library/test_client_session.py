"""Port of EppClientSessionTest: session state after undecodable responses.

Runs against a scripted RFC 5734 server on the loopback interface.
"""

from __future__ import annotations

import socket
import struct
import threading
from collections.abc import Iterator
from collections.abc import Set as AbstractSet
from datetime import timedelta

import pytest

from eppclient.client import EppClient
from eppclient.command import Poll
from eppclient.config import EppClientConfig
from eppclient.errors import DecodeError, EppError
from eppclient.profile import (
    BaseProfile,
    EppGreeting,
    ProfileMatch,
    ProfileRegistry,
    ProfileSelector,
)
from eppclient.session import EppSessionFactory
from eppclient.xml.codec import BaseCodec

GREETING = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<epp xmlns="urn:ietf:params:xml:ns:epp-1.0"><greeting>'
    "<svID>Loopback test server</svID><svDate>2026-11-20T00:00:00Z</svDate>"
    "<svcMenu><version>1.0</version><lang>en</lang>"
    "<objURI>urn:ietf:params:xml:ns:domain-1.0</objURI>"
    "<objURI>urn:ietf:params:xml:ns:contact-1.0</objURI>"
    "</svcMenu></greeting></epp>"
)


def response(children: str) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<epp xmlns="urn:ietf:params:xml:ns:epp-1.0"><response>'
        + children
        + "<trID><svTRID>sv-1</svTRID></trID></response></epp>"
    )


LOGIN_OK = response('<result code="1000"><msg>OK</msg></result>')

# A poll message whose count is not a number: the strict codec rejects the whole reply.
BROKEN_POLL = response(
    '<result code="1301"><msg>ack to dequeue</msg></result>'
    '<msgQ count="many" id="4242"><msg>Notice</msg></msgQ>'
)

EMPTY_QUEUE = response('<result code="1300"><msg>No messages</msg></result>')


class _TestProfile(BaseProfile):
    """Minimal profile over the common RFC codec."""

    def __init__(self) -> None:
        self._codec = BaseCodec("1")

    @property
    def version(self) -> str:
        return "1"

    @property
    def priority(self) -> int:
        return 0

    def match(self, greeting: EppGreeting) -> ProfileMatch:
        return ProfileMatch.success()

    @property
    def codec(self) -> BaseCodec:
        return self._codec

    @property
    def supported_operations(self) -> AbstractSet[str]:
        return frozenset({"session:poll"})


PROFILE = _TestProfile()


def _write(connection: socket.socket, xml: str) -> None:
    payload = xml.encode("utf-8")
    connection.sendall(struct.pack(">i", len(payload) + 4) + payload)


def _read_exactly(connection: socket.socket, count: int) -> bytes:
    data = b""
    while len(data) < count:
        chunk = connection.recv(count - len(data))
        if not chunk:
            raise OSError("closed")
        data += chunk
    return data


def _read(connection: socket.socket) -> str:
    (length,) = struct.unpack(">i", _read_exactly(connection, 4))
    return _read_exactly(connection, length - 4).decode("utf-8")


class _Loopback:
    def __init__(self) -> None:
        self.clients: list[EppClient] = []
        self.servers: list[threading.Thread] = []

    def connect(self, *responses: str) -> EppClient:
        """Starts a one-connection server that answers each request with the next response."""
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)

        def serve() -> None:
            try:
                with listener:
                    connection, _ = listener.accept()
                    with connection:
                        _write(connection, GREETING)
                        for reply in responses:
                            _read(connection)
                            _write(connection, reply)
                        while True:  # wait for the client to hang up
                            _read(connection)
            except OSError:
                pass  # the client closed the connection; the test is over

        server = threading.Thread(target=serve, daemon=True)
        server.start()
        self.servers.append(server)
        config = EppClientConfig(
            host="127.0.0.1",
            port=listener.getsockname()[1],
            tls=False,
            allow_plaintext_for_ote=True,
            connect_timeout=timedelta(seconds=5),
            read_timeout=timedelta(seconds=5),
            login="test-registrar",
            password="test-password-1",
            profile=PROFILE,
        )
        factory = EppSessionFactory(ProfileRegistry.of(PROFILE), ProfileSelector())
        client = factory.open(config)
        self.clients.append(client)
        return client


@pytest.fixture
def loopback() -> Iterator[_Loopback]:
    state = _Loopback()
    yield state
    for client in state.clients:
        client.close()
    for server in state.servers:
        server.join(5)


def test_undecodable_reply_keeps_the_session_authenticated(loopback: _Loopback) -> None:
    """EppClientSessionTest.undecodableReplyKeepsTheSessionAuthenticated"""
    client = loopback.connect(LOGIN_OK, BROKEN_POLL, EMPTY_QUEUE)
    client.login()
    assert client.state is EppClient.State.AUTHENTICATED
    request = Poll.request()

    with pytest.raises(EppError) as caught:
        client.execute(request)

    assert isinstance(caught.value, DecodeError)
    assert client.state is EppClient.State.AUTHENTICATED
    follow_up = client.execute(request)
    assert follow_up.result.code == 1300


def test_wire_exchange_keeps_both_documents_and_the_message_id_for_ack(
    loopback: _Loopback,
) -> None:
    """EppClientSessionTest.wireExchangeKeepsBothDocumentsAndTheMessageIdForAck"""
    client = loopback.connect(LOGIN_OK, BROKEN_POLL)
    client.login()
    prepared = client.prepare(Poll.request())

    with pytest.raises(DecodeError) as caught:
        client.execute_prepared(prepared)

    failure = caught.value
    assert failure.request_xml == prepared.xml
    assert failure.response_xml == BROKEN_POLL
    assert failure.message_queue.message_id == "4242"
    assert client.state is EppClient.State.AUTHENTICATED


def test_undecodable_reply_that_ends_the_session_closes_it(loopback: _Loopback) -> None:
    """EppClientSessionTest.undecodableReplyThatEndsTheSessionClosesIt"""
    closing = response(
        '<result code="2500"><msg>Command failed; server closing</msg></result>'
        '<msgQ count="many" id="1"/>'
    )
    client = loopback.connect(LOGIN_OK, closing)
    client.login()

    with pytest.raises(EppError):
        client.execute(Poll.request())

    assert client.state is EppClient.State.CLOSED


def test_undecodable_login_reply_closes_the_session(loopback: _Loopback) -> None:
    """EppClientSessionTest.undecodableLoginReplyClosesTheSession"""
    client = loopback.connect(BROKEN_POLL)

    with pytest.raises(DecodeError):
        client.login()

    assert client.state is EppClient.State.CLOSED


def test_undecodable_password_change_reply_masks_both_passwords(loopback: _Loopback) -> None:
    """EppClientSessionTest.undecodablePasswordChangeReplyMasksBothPasswords"""
    client = loopback.connect(BROKEN_POLL)

    with pytest.raises(DecodeError) as caught:
        client.login_with_wire("new-secret-2")

    failure = caught.value
    request = failure.request_xml
    assert "test-password-1" not in request, request
    assert "new-secret-2" not in request, request
    assert "newPW" in request, request
    assert "***" in request, request
    assert "test-registrar" in request, request
    assert failure.response_xml == BROKEN_POLL
    assert str(failure).startswith("Cannot decode EPP response")
    assert client.state is EppClient.State.CLOSED
