"""RFC 5734 length-prefixed blocking transport (Java ``EppTransport`` + ``EppFrameChannel``).

Each frame is a 4-byte big-endian length that includes the header itself, followed by the UTF-8
XML payload. Frames larger than 16 MiB are rejected.
"""

from __future__ import annotations

import contextlib
import os
import socket
import ssl
import struct
import tempfile
import time
from pathlib import Path
from typing import Any, Protocol

from eppclient.config import EppClientConfig, TlsConfig
from eppclient.errors import TransportError

__all__ = [
    "HEADER_LENGTH",
    "MAX_FRAME_LENGTH",
    "MAX_PAYLOAD_LENGTH",
    "EppTransport",
    "FrameTransport",
    "build_ssl_context",
    "encode_frame",
    "read_frame",
]

HEADER_LENGTH = 4
MAX_FRAME_LENGTH = 16 * 1024 * 1024
MAX_PAYLOAD_LENGTH = MAX_FRAME_LENGTH - HEADER_LENGTH
"""Largest UTF-8 XML payload that fits into one frame together with its length header."""

_HEADER = struct.Struct(">i")


class FrameTransport(Protocol):
    """What :class:`~eppclient.client.EppClient` needs from a transport."""

    def exchange(self, xml: str) -> str:
        """Sends one frame and returns the next frame; raises on any transport failure."""
        ...

    def close(self) -> None:
        """Closes the connection; repeated calls have no effect."""
        ...


def encode_frame(xml: str) -> bytes:
    """Header plus UTF-8 payload; ``TransportError`` if the payload exceeds the frame limit."""
    payload = xml.encode("utf-8", "replace")
    if len(payload) > MAX_PAYLOAD_LENGTH:
        raise TransportError("EPP frame is too large")
    return _HEADER.pack(len(payload) + HEADER_LENGTH) + payload


def _receive_exactly(connection: socket.socket, count: int, deadline: float | None) -> bytes:
    chunks: list[bytes] = []
    remaining = count
    while remaining > 0:
        if deadline is not None:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError
            connection.settimeout(left)
        chunk = connection.recv(min(remaining, 1024 * 1024))
        if not chunk:
            raise TransportError("EPP connection closed while reading a frame")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_frame(connection: socket.socket, frame_timeout: float | None = None) -> str:
    """Reads one frame; malformed UTF-8 is replaced with U+FFFD (as Java's ``new String``).

    With ``frame_timeout`` (seconds) the whole frame, length header included, must arrive within
    that time; a socket timeout alone restarts on every read, so a peer sending one byte at a time
    could hold the read indefinitely. The socket's own timeout is restored afterwards.
    """
    previous = connection.gettimeout()
    deadline = None if frame_timeout is None else time.monotonic() + frame_timeout
    try:
        (length,) = _HEADER.unpack(_receive_exactly(connection, HEADER_LENGTH, deadline))
        if length < HEADER_LENGTH or length > MAX_FRAME_LENGTH:
            raise TransportError(f"Invalid EPP frame length: {length}")
        payload = _receive_exactly(connection, length - HEADER_LENGTH, deadline)
    except TransportError:
        raise
    except TimeoutError as error:
        raise TransportError("EPP read timed out") from error
    except OSError as error:
        raise TransportError(f"EPP read failed: {error}") from error
    finally:
        if deadline is not None:
            with contextlib.suppress(OSError):
                connection.settimeout(previous)
    return payload.decode("utf-8", "replace")


class EppTransport:
    """One blocking connection; exchanges are strictly sequential. Not thread-safe."""

    __slots__ = ("_closed", "_frame_timeout", "_socket")

    def __init__(self, connection: socket.socket, frame_timeout: float | None = None) -> None:
        """``frame_timeout`` (seconds), when given, bounds each whole response frame."""
        self._socket = connection
        self._frame_timeout = frame_timeout
        self._closed = False

    @classmethod
    def open(cls, config: EppClientConfig) -> tuple[EppTransport, str]:
        """Connects, completes TLS when configured and reads the greeting frame.

        The connect timeout bounds the TCP connect; the read timeout bounds each read of the TLS
        handshake and every whole response frame (greeting included), as Java's
        ``EppFrameChannel``. Raises :class:`TransportError` on failure; the socket is closed.
        """
        context = build_ssl_context(config.tls_config) if config.tls else None
        frame_timeout = config.read_timeout.total_seconds()
        try:
            raw = socket.create_connection(
                (config.host, config.port), timeout=config.connect_timeout.total_seconds()
            )
        except OSError as error:
            raise TransportError(
                f"Cannot connect to {config.host}:{config.port}: {error}"
            ) from error
        connection: socket.socket = raw
        try:
            raw.settimeout(frame_timeout)
            if context is not None:
                connection = context.wrap_socket(raw, server_hostname=config.host)
            transport = cls(connection, frame_timeout)
            greeting = read_frame(connection, frame_timeout)
        except TransportError:
            _close_quietly(connection, raw)
            raise
        except ssl.SSLError as error:
            _close_quietly(connection, raw)
            raise TransportError(f"TLS handshake failed: {error}") from error
        except TimeoutError as error:
            _close_quietly(connection, raw)
            raise TransportError("EPP connection timed out") from error
        except Exception as error:
            _close_quietly(connection, raw)
            raise TransportError(f"Cannot open EPP connection: {error}") from error
        return transport, greeting

    def exchange(self, xml: str) -> str:
        """Writes one frame and reads the next one as the response."""
        self.write(xml)
        return self.read()

    def write(self, xml: str) -> None:
        """Writes one frame."""
        frame = encode_frame(xml)
        if self._closed:
            raise TransportError("EPP connection is closed")
        try:
            self._socket.sendall(frame)
        except TimeoutError as error:
            raise TransportError("EPP write timed out") from error
        except OSError as error:
            raise TransportError(f"EPP write failed: {error}") from error

    def read(self) -> str:
        """Reads one frame."""
        if self._closed:
            raise TransportError("EPP connection is closed")
        return read_frame(self._socket, self._frame_timeout)

    @property
    def closed(self) -> bool:
        return self._closed

    def close(self) -> None:
        """Closes the socket; repeated calls have no effect."""
        if self._closed:
            return
        self._closed = True
        with contextlib.suppress(OSError):
            self._socket.close()


def _close_quietly(*connections: socket.socket) -> None:
    for connection in connections:
        with contextlib.suppress(OSError):
            connection.close()


# --------------------------------------------------------------------------------------- TLS


def build_ssl_context(config: TlsConfig) -> ssl.SSLContext:
    """Client TLS context with hostname verification and SNI.

    Without a trust store the system default CAs are trusted (``ssl.create_default_context``);
    with one, only its certificates. A key store supplies the client certificate. PEM paths are
    used directly; PKCS12 stores need ``cryptography``. Raises :class:`TransportError` when a
    store cannot be loaded.
    """
    try:
        if config.trust_store is None:
            context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
        else:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            _load_trust_store(context, config)
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        if config.key_store is not None:
            _load_key_store(context, config)
        return context
    except TransportError:
        raise
    except Exception as error:
        raise TransportError(f"Cannot initialize TLS: {error}") from error


def _load_trust_store(context: ssl.SSLContext, config: TlsConfig) -> None:
    if config.trust_store is None:
        raise TransportError("Trust store path is not set")
    if config.trust_store_type == "PEM":
        context.load_verify_locations(cafile=os.fspath(config.trust_store))
        return
    _, certificate, additional = _read_pkcs12(config.trust_store, config.trust_store_password)
    from cryptography.hazmat.primitives.serialization import Encoding

    certificates = ([certificate] if certificate is not None else []) + list(additional)
    if not certificates:
        raise TransportError("Trust store contains no certificates")
    pem = "".join(item.public_bytes(Encoding.PEM).decode("ascii") for item in certificates)
    context.load_verify_locations(cadata=pem)


def _load_key_store(context: ssl.SSLContext, config: TlsConfig) -> None:
    if config.key_store is None:
        raise TransportError("Key store path is not set")
    if config.key_store_type == "PEM":
        context.load_cert_chain(
            os.fspath(config.key_store), password=config.key_store_password or None
        )
        return
    key, certificate, additional = _read_pkcs12(config.key_store, config.key_store_password)
    if key is None or certificate is None:
        raise TransportError("Key store has no private key with a certificate")
    from cryptography.hazmat.primitives.serialization import (
        BestAvailableEncryption,
        Encoding,
        PrivateFormat,
    )

    # The PEM copy is encrypted with a one-time passphrase and lives only while it is loaded.
    passphrase = os.urandom(32).hex().encode("ascii")
    pem = key.private_bytes(
        Encoding.PEM, PrivateFormat.PKCS8, BestAvailableEncryption(passphrase)
    ) + b"".join(item.public_bytes(Encoding.PEM) for item in [certificate, *additional])
    descriptor, name = tempfile.mkstemp(prefix="eppclient-", suffix=".pem")
    try:
        with contextlib.suppress(OSError):
            os.chmod(name, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(pem)
        context.load_cert_chain(name, password=passphrase)
    finally:
        with contextlib.suppress(OSError):
            os.remove(name)


def _read_pkcs12(path: Path, password: str) -> tuple[Any, Any, list[Any]]:
    try:
        from cryptography.hazmat.primitives.serialization import pkcs12
    except ImportError as error:
        raise TransportError(
            "PKCS12 key/trust stores require the 'cryptography' package "
            "(pip install eppclient[tls]); PEM stores work without it"
        ) from error
    data = Path(path).read_bytes()
    candidates: list[bytes | None] = [password.encode("utf-8")] if password else [None, b""]
    failure: Exception | None = None
    for candidate in candidates:
        try:
            key, certificate, additional = pkcs12.load_key_and_certificates(data, candidate)
            return key, certificate, list(additional)
        except ValueError as error:
            failure = error
    raise TransportError(f"Cannot read PKCS12 store {path}: {failure}") from failure
