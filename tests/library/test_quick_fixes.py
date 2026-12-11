"""Regression tests for the vadim-repair1 quick fixes.

- the production transport bounds a whole response frame, not each read;
- ``equals_ignore_case`` compares UTF-16 units and never raises on surrogate pairs;
- an interrupt mid-exchange closes the session instead of leaving the stream out of step.
"""

from __future__ import annotations

import socket
import struct
import threading
import time
from collections.abc import Callable, Iterator

import pytest

from eppclient.errors import TransportError
from eppclient.internal.transport import EppTransport, read_frame
from eppclient.xml.decode import equals_ignore_case

XML = '<epp xmlns="urn:ietf:params:xml:ns:epp-1.0"/>'

Peer = Callable[[socket.socket], None]


def frame(xml: str) -> bytes:
    payload = xml.encode("utf-8")
    return struct.pack(">i", len(payload) + 4) + payload


class _Loopback:
    def __init__(self) -> None:
        self.sockets: list[socket.socket] = []
        self.peers: list[threading.Thread] = []

    def connect(self, peer: Peer) -> socket.socket:
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        self.sockets.append(listener)

        def serve() -> None:
            try:
                accepted, _ = listener.accept()
                with accepted:
                    peer(accepted)
                    while accepted.recv(4096):
                        pass
            except (OSError, TimeoutError):
                pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.peers.append(thread)
        client = socket.create_connection(listener.getsockname())
        self.sockets.append(client)
        return client


@pytest.fixture
def loopback() -> Iterator[_Loopback]:
    state = _Loopback()
    yield state
    for resource in state.sockets:
        resource.close()
    for thread in state.peers:
        thread.join(5)


# ------------------------------------------------------------------------- frame deadline


def test_read_frame_restores_the_socket_timeout(loopback: _Loopback) -> None:
    connection = loopback.connect(lambda output: output.sendall(frame(XML)))
    connection.settimeout(4.0)

    assert read_frame(connection, 5.0) == XML
    assert connection.gettimeout() == 4.0


def test_transport_read_survives_a_slow_frame_within_the_deadline(loopback: _Loopback) -> None:
    data = frame(XML)

    def peer(output: socket.socket) -> None:
        for start in range(0, len(data), 16):
            output.sendall(data[start : start + 16])
            time.sleep(0.02)

    connection = loopback.connect(peer)
    connection.settimeout(5.0)

    assert EppTransport(connection, 10.0).read() == XML


def test_trickling_peer_cannot_stretch_a_transport_read(loopback: _Loopback) -> None:
    def peer(output: socket.socket) -> None:
        # Each byte arrives well inside the socket timeout; the whole frame would need 50 s.
        output.sendall(struct.pack(">i", 1_000 + 4))
        for _ in range(1_000):
            output.sendall(b"x")
            time.sleep(0.05)

    connection = loopback.connect(peer)
    connection.settimeout(0.5)
    started = time.monotonic()

    with pytest.raises(TransportError, match="timed out"):
        EppTransport(connection, 0.5).read()

    assert time.monotonic() - started < 5


# --------------------------------------------------------------------- equals_ignore_case


def test_equals_ignore_case_matches_java_for_plain_text() -> None:
    assert equals_ignore_case("Example.KZ", "example.kz")
    assert equals_ignore_case("ПРИМЕР.ҚАЗ", "пример.қаз")
    assert not equals_ignore_case("example.kz", "example.kg")


def test_equals_ignore_case_surrogate_pair_against_two_bmp_chars_is_false() -> None:
    # Same UTF-16 length (2 units each); used to raise ValueError from zip(strict=True).
    assert not equals_ignore_case("\U0001f600", "ab")
    assert equals_ignore_case("a\U0001f600", "A\U0001f600")


# ------------------------------------------------------------------ interrupt mid-exchange


class _InterruptingTransport:
    def __init__(self) -> None:
        self.closed = False

    def exchange(self, xml: str) -> str:
        raise KeyboardInterrupt

    def close(self) -> None:
        self.closed = True


def test_interrupt_mid_exchange_closes_the_session() -> None:
    from eppclient.client import EppClient, SessionState

    transport = _InterruptingTransport()
    client = EppClient.__new__(EppClient)
    # Only the attributes _exchange/close touch; avoids a real greeting and profile.
    client._transport = transport  # type: ignore[attr-defined]
    client._state = SessionState.AUTHENTICATED  # type: ignore[attr-defined]

    with pytest.raises(KeyboardInterrupt):
        client._exchange("<epp/>", lambda response: response)  # type: ignore[attr-defined]

    assert transport.closed
    assert client.state is SessionState.CLOSED
