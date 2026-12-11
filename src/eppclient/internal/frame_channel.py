"""RFC 5734 frame channel with a deadline per response frame (Java ``EppFrameChannel``).

A channel over a socket bounds the time for a whole response frame, length header included. A
socket timeout alone restarts on every read, so a peer sending one byte at a time could hold a read
for as long as it likes. The Java class does the same. The production transport
(:mod:`eppclient.internal.transport`) applies the same per-frame deadline in ``read_frame``; this
channel is kept for stream-based use and its tests.

Every failure raises :class:`~eppclient.errors.TransportError`. After one, the stream position is
unknown and the connection must be closed.
"""

from __future__ import annotations

import socket
import struct
import time
from datetime import timedelta
from typing import BinaryIO, Final

from eppclient.errors import TransportError
from eppclient.internal.transport import (
    HEADER_LENGTH,
    MAX_FRAME_LENGTH,
    MAX_PAYLOAD_LENGTH,
)

__all__ = ["EppFrameChannel"]

_HEADER: Final = struct.Struct(">i")
_MIN_FRAME_TIMEOUT: Final = timedelta(milliseconds=1)


class EppFrameChannel:
    """Frames over byte streams, or over a connected socket with a deadline for each response.

    Create it with the constructor for streams, or with :meth:`over_socket`. The caller owns the
    streams and the socket and closes them.
    """

    __slots__ = ("_connection", "_frame_timeout", "_input", "_output")

    def __init__(self, input_stream: BinaryIO, output_stream: BinaryIO) -> None:
        """Channel over plain streams: each read is bounded only by the stream itself.

        :raises TypeError: if a stream is None
        """
        if input_stream is None:
            raise TypeError("input")
        if output_stream is None:
            raise TypeError("output")
        self._input: BinaryIO | None = input_stream
        self._output: BinaryIO | None = output_stream
        self._connection: socket.socket | None = None
        self._frame_timeout: timedelta | None = None

    @classmethod
    def over_socket(cls, connection: socket.socket, frame_timeout: timedelta) -> EppFrameChannel:
        """Channel over a connected socket: each response frame must arrive within ``frame_timeout``.

        The socket's timeout is restored after each frame is read.

        :raises TypeError: if the socket or the timeout is None
        :raises ValueError: if ``frame_timeout`` is shorter than 1 ms
        """
        if connection is None:
            raise TypeError("socket")
        if frame_timeout is None:
            raise TypeError("frame_timeout")
        if frame_timeout < _MIN_FRAME_TIMEOUT:
            raise ValueError("frameTimeout must be at least 1 ms")
        channel = cls.__new__(cls)
        channel._input = None
        channel._output = None
        channel._connection = connection
        channel._frame_timeout = frame_timeout
        return channel

    def exchange(self, xml: str) -> str:
        """Writes one frame and reads the response frame."""
        self.write(xml)
        return self.read()

    def write(self, xml: str) -> None:
        """Writes one frame; a payload over the frame limit raises before anything is sent."""
        payload = xml.encode("utf-8", "replace")
        if len(payload) > MAX_PAYLOAD_LENGTH:
            raise TransportError("EPP frame is too large")
        frame = _HEADER.pack(len(payload) + HEADER_LENGTH) + payload
        try:
            if self._connection is not None:
                self._connection.sendall(frame)
            else:
                assert self._output is not None
                self._output.write(frame)
                self._output.flush()
        except OSError as error:
            raise TransportError(f"EPP write failed: {error}") from error

    def read(self) -> str:
        """Reads one frame; malformed UTF-8 is replaced with U+FFFD, as Java's ``new String``."""
        if self._connection is None:
            return self._read_frame(None)
        previous = self._connection.gettimeout()
        assert self._frame_timeout is not None
        deadline = time.monotonic() + self._frame_timeout.total_seconds()
        try:
            return self._read_frame(deadline)
        finally:
            self._connection.settimeout(previous)

    def _read_frame(self, deadline: float | None) -> str:
        header = self._read_fully(HEADER_LENGTH, deadline)
        (length,) = _HEADER.unpack(header)
        if length < HEADER_LENGTH or length > MAX_FRAME_LENGTH:
            raise TransportError(f"Invalid EPP frame length: {length}")
        payload = self._read_fully(length - HEADER_LENGTH, deadline)
        return payload.decode("utf-8", "replace")

    def _read_fully(self, count: int, deadline: float | None) -> bytes:
        data = bytearray()
        while len(data) < count:
            if self._connection is not None:
                self._connection.settimeout(self._time_left(deadline))
                try:
                    chunk = self._connection.recv(count - len(data))
                except TimeoutError as error:
                    raise TransportError(self._timeout_message()) from error
                except OSError as error:
                    raise TransportError(f"EPP read failed: {error}") from error
            else:
                assert self._input is not None
                try:
                    chunk = self._input.read(count - len(data))
                except OSError as error:
                    raise TransportError(f"EPP read failed: {error}") from error
            if not chunk:
                raise TransportError("EPP connection closed while reading a frame")
            data += chunk
        return bytes(data)

    def _time_left(self, deadline: float | None) -> float:
        """Seconds until the frame deadline; a non-positive value fails before any read."""
        assert deadline is not None
        left = deadline - time.monotonic()
        if left <= 0:
            raise TransportError(self._timeout_message())
        return left

    def _timeout_message(self) -> str:
        assert self._frame_timeout is not None
        millis = int(self._frame_timeout / timedelta(milliseconds=1))
        return f"EPP frame not received within {millis} ms"
