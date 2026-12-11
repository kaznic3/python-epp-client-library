"""Port of EppFrameChannelTest: RFC 5734 framing and the whole-frame read deadline.

Java ``IOException`` is ``TransportError``; ``SocketTimeoutException`` is a ``TransportError``
whose message says the frame was not received in time.
"""

from __future__ import annotations

import io
import socket
import struct
import threading
import time
from collections.abc import Callable, Iterator
from datetime import timedelta

import pytest

from eppclient.errors import TransportError
from eppclient.internal.frame_channel import EppFrameChannel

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
        """Connects to a one-connection loopback server that runs ``peer``."""
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        self.sockets.append(listener)

        def serve() -> None:
            try:
                accepted, _ = listener.accept()
                with accepted:
                    peer(accepted)
                    # Keep the connection open until the client hangs up.
                    while accepted.recv(4096):
                        pass
            except (OSError, TimeoutError):
                pass  # the client closed the connection; the test is over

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


def test_stream_channel_writes_and_reads_length_prefixed_frames() -> None:
    """EppFrameChannelTest.streamChannelWritesAndReadsLengthPrefixedFrames"""
    written = io.BytesIO()
    channel = EppFrameChannel(io.BytesIO(frame(XML)), written)

    channel.write(XML)

    assert written.getvalue() == frame(XML)
    assert channel.read() == XML


def test_invalid_frame_length_is_rejected() -> None:
    """EppFrameChannelTest.invalidFrameLengthIsRejected"""
    channel = EppFrameChannel(io.BytesIO(bytes([0, 0, 0, 3])), io.BytesIO())

    with pytest.raises(TransportError) as failure:
        channel.read()

    assert str(failure.value) == "Invalid EPP frame length: 3"


def test_truncated_frame_reports_the_closed_connection() -> None:
    """EppFrameChannelTest.truncatedFrameReportsTheClosedConnection"""
    whole = frame(XML)
    channel = EppFrameChannel(io.BytesIO(whole[:-5]), io.BytesIO())

    with pytest.raises(TransportError) as failure:
        channel.read()

    assert str(failure.value) == "EPP connection closed while reading a frame"


def test_socket_channel_reads_a_frame_and_restores_the_read_timeout(
    loopback: _Loopback,
) -> None:
    """EppFrameChannelTest.socketChannelReadsAFrameAndRestoresTheReadTimeout"""
    connection = loopback.connect(lambda output: output.sendall(frame(XML)))
    connection.settimeout(4.0)
    channel = EppFrameChannel.over_socket(connection, timedelta(seconds=5))

    assert channel.read() == XML
    assert connection.gettimeout() == 4.0


def test_slow_frame_within_the_deadline_is_read(loopback: _Loopback) -> None:
    """EppFrameChannelTest.slowFrameWithinTheDeadlineIsRead"""
    data = frame(XML)

    def peer(output: socket.socket) -> None:
        for start in range(0, len(data), 16):
            output.sendall(data[start : start + 16])
            time.sleep(0.02)

    connection = loopback.connect(peer)
    connection.settimeout(5.0)
    channel = EppFrameChannel.over_socket(connection, timedelta(seconds=10))

    assert channel.read() == XML


def test_trickling_peer_cannot_stretch_a_frame_beyond_the_deadline(
    loopback: _Loopback,
) -> None:
    """EppFrameChannelTest.tricklingPeerCannotStretchAFrameBeyondTheDeadline"""

    def peer(output: socket.socket) -> None:
        # Announces 1000 bytes and sends one every 50 ms: each read alone stays well inside
        # the socket timeout, the whole frame would need 50 s.
        output.sendall(struct.pack(">i", 1_000 + 4))
        for _ in range(1_000):
            output.sendall(b"x")
            time.sleep(0.05)

    connection = loopback.connect(peer)
    connection.settimeout(0.5)
    channel = EppFrameChannel.over_socket(connection, timedelta(milliseconds=500))
    started = time.monotonic()

    with pytest.raises(TransportError, match="not received within"):
        channel.read()

    elapsed = (time.monotonic() - started) * 1000
    assert elapsed < 5_000, f"frame read took {elapsed:.0f} ms"


def test_silent_peer_times_out_at_the_frame_deadline(loopback: _Loopback) -> None:
    """EppFrameChannelTest.silentPeerTimesOutAtTheFrameDeadline"""
    connection = loopback.connect(lambda output: None)
    connection.settimeout(60.0)
    channel = EppFrameChannel.over_socket(connection, timedelta(milliseconds=300))
    started = time.monotonic()

    with pytest.raises(TransportError, match="not received within"):
        channel.read()

    assert time.monotonic() - started < 10


def test_frame_timeout_must_be_positive(loopback: _Loopback) -> None:
    """EppFrameChannelTest.frameTimeoutMustBePositive"""
    connection = loopback.connect(lambda output: None)

    with pytest.raises(ValueError):
        EppFrameChannel.over_socket(connection, timedelta(0))
