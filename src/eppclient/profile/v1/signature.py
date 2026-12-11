"""kz-law-ext 2.0 digital signatures (Java ``DigitalSignature`` and ``DetachedSignature``).

Signature generation stays external (NCALayer, the НУЦ РК SDK): the registrar application does not
hold the registrant's private key. This module reads and normalises the detached CMS signature
such tools produce and carries it as a command extension of ``domain:update``.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
from dataclasses import dataclass
from enum import Enum

from eppclient._compat import is_blank, utf16_len
from eppclient.command.base import CommandExtension, masked_repr

__all__ = [
    "MAX_FILE_BYTES",
    "ActionType",
    "DetachedSignature",
    "DigitalSignature",
    "DocSpec",
    "SignerRole",
    "normalize_base64",
    "read_base64",
    "sha256_hex",
    "signature_hash",
]

MAX_FILE_BYTES = 1024 * 1024
"""Largest accepted CMS signature, 1 MiB."""

_MAX_BASE64_CHARS = 4 * ((MAX_FILE_BYTES + 2) // 3)
_TOO_LARGE = "signatureValue exceeds the 1 MiB CMS limit"
_JAVA_WHITESPACE = re.compile(r"[ \t\n\x0b\f\r]")
_PEM_ARMOR = re.compile("-----(BEGIN|END) [A-Z0-9 ]+-----")
_BASE64_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
_BASE64_SHAPE = re.compile("([A-Za-z0-9+/]*)(=*)(.*)", re.DOTALL)


def _java_base64_decode(text: str) -> bytes:
    """``Base64.getDecoder().decode``: strict alphabet, padding optional but correct if present."""
    for char in text:
        if char not in _BASE64_ALPHABET and char != "=":
            raise ValueError(f"Illegal base64 character {ord(char):x}")
    match = _BASE64_SHAPE.fullmatch(text)
    if match is None:  # unreachable: the pattern matches any string
        raise ValueError("Input byte array is not Base64")
    body, padding, rest = match.groups()
    remainder = len(body) % 4
    if remainder == 1:
        raise ValueError("Last unit does not have enough valid bits")
    needed = (4 - remainder) % 4
    if padding:
        if needed == 0 or len(padding) < needed:
            raise ValueError("Input byte array has wrong 4-byte ending unit")
        if len(padding) > needed or rest:
            raise ValueError(f"Input byte array has incorrect ending byte at {len(body) + needed}")
    return base64.b64decode(body + "=" * needed, validate=True)


def normalize_base64(value: str | None) -> str:
    """Removes whitespace and checks that the value is Base64 of a DER structure (SEQUENCE).

    :returns: canonical Base64 without whitespace
    :raises ValueError: if value is blank, not Base64, too large, or does not decode to a DER
        SEQUENCE of at least 16 bytes
    """
    if value is not None and utf16_len(value) > _MAX_BASE64_CHARS:
        raise ValueError(_TOO_LARGE)
    if value is None or is_blank(value):
        raise ValueError("signatureValue must not be empty")
    compact = _JAVA_WHITESPACE.sub("", value)
    try:
        decoded = _java_base64_decode(compact)
    except ValueError as error:
        raise ValueError("signatureValue must be Base64") from error
    if len(decoded) > MAX_FILE_BYTES:
        raise ValueError(_TOO_LARGE)
    if len(decoded) < 16 or decoded[0] != 0x30:
        raise ValueError("signatureValue is not a DER-encoded CMS SignedData structure")
    return base64.b64encode(decoded).decode("ascii")


def read_base64(source: bytes | bytearray | os.PathLike[str]) -> str:
    """Reads a CMS signature as DER bytes, PEM (``-----BEGIN CMS-----`` or ``PKCS7``) or Base64.

    :param source: the uploaded file content (at most :data:`MAX_FILE_BYTES` bytes) or the path of
        the signature file
    :returns: canonical Base64 of the DER structure for ``kz-law-ext:signatureValue``
    :raises OSError: if the file cannot be read or exceeds the limit
    :raises ValueError: if the content is too large or not a DER-encoded CMS structure
    :raises TypeError: if ``source`` is a ``str`` (ambiguous between a path and Base64 text)
    """
    if isinstance(source, bytes | bytearray):
        return _read_bytes(bytes(source))
    if isinstance(source, os.PathLike):
        return _read_bytes(_read_file(source))
    if source is None:
        raise ValueError("CMS signature exceeds 1 MiB")
    raise TypeError("source must be bytes or a path-like object")


def _read_file(path: os.PathLike[str]) -> bytes:
    if os.path.getsize(path) > MAX_FILE_BYTES:
        raise OSError("CMS signature file exceeds 1 MiB")
    with open(path, "rb") as stream:
        # The size limit also applies during reading because the file may grow after getsize().
        data = stream.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise OSError("CMS signature file exceeds 1 MiB")
    return data


def _read_bytes(data: bytes) -> str:
    if len(data) > MAX_FILE_BYTES:
        raise ValueError("CMS signature exceeds 1 MiB")
    if data and data[0] == 0x30:
        return normalize_base64(base64.b64encode(data).decode("ascii"))
    text = data.decode("ascii", errors="replace")
    return normalize_base64(_PEM_ARMOR.sub("", text))


def sha256_hex(value: bytes) -> str:
    """SHA-256 digest of ``value`` as lower-case hexadecimal text."""
    return hashlib.sha256(value).hexdigest()


def signature_hash(base64_cms: str) -> str:
    """``signatureHash`` as ``domain:info`` reports it: SHA-256 of the canonical Base64 text.

    The registry hashes the ASCII Base64 text of the signature, not the decoded DER bytes.

    :raises ValueError: if the value is not Base64 of a DER structure
    """
    return sha256_hex(normalize_base64(base64_cms).encode("ascii"))


class DetachedSignature:
    """Namespace mirroring the Java ``DetachedSignature`` utility class."""

    __slots__ = ()

    MAX_FILE_BYTES = MAX_FILE_BYTES
    read_base64 = staticmethod(read_base64)
    normalize_base64 = staticmethod(normalize_base64)
    signature_hash = staticmethod(signature_hash)
    sha256_hex = staticmethod(sha256_hex)


class ActionType(Enum):
    """Registry operation the signature confirms; the value is sent in XML.

    The XSD of kz-law-ext 2.0.1 enumerates REGISTRANT-IDENTITY-VERIFICATION; the integration guide
    prose names it REGISTRANT-IDENTITY-CONFIRMATION. The formal schema value is sent.
    """

    REGISTRANT_IDENTITY_VERIFICATION = "REGISTRANT-IDENTITY-VERIFICATION"

    @property
    def wire(self) -> str:
        """The value sent in XML."""
        return str(self.value)


class DocSpec(Enum):
    """Algorithm that builds the signed document from domain and registrant data."""

    REGISTRANT_IDENTITY_CONFIRMATION_V1 = "DOC-SPEC-REGISTRANT-IDENTITY-CONFIRMATION-V1"

    @property
    def wire(self) -> str:
        """The value sent in XML."""
        return str(self.value)


class SignerRole(Enum):
    """Party that signed the document; the wire value equals the name."""

    CURRENT_REGISTRANT = "CURRENT_REGISTRANT"
    NEW_REGISTRANT = "NEW_REGISTRANT"
    REGISTRAR = "REGISTRAR"

    @property
    def wire(self) -> str:
        """The value sent in XML."""
        return self.name


@dataclass(frozen=True, slots=True, repr=False)
class DigitalSignature(CommandExtension):
    """kz-law-ext 2.0 ``digitalSignature`` for ``domain:update``.

    A detached CMS/CAdES-T signature (Base64) of the document built by ``doc_spec_algorithm``
    (see :class:`eppclient.profile.v1.identity_document.RegistrantIdentityDocument`). The
    registry accepts certificates of the National Certification Authority of Kazakhstan (НУЦ РК)
    only and requires a TSP timestamp.

    :param action_type: registry operation the signature confirms
    :param doc_spec_algorithm: algorithm that builds the signed document
    :param signer_role: party who signed the document
    :param base64_cms: detached CMS signature in Base64; whitespace is removed and the value is
        checked
    :raises TypeError: if an attribute is ``None``
    :raises ValueError: if ``base64_cms`` is not a valid DER-encoded CMS structure
    """

    action_type: ActionType
    doc_spec_algorithm: DocSpec
    signer_role: SignerRole
    base64_cms: str

    def __post_init__(self) -> None:
        if self.action_type is None:
            raise TypeError("actionType")
        if self.doc_spec_algorithm is None:
            raise TypeError("docSpecAlg")
        if self.signer_role is None:
            raise TypeError("signerRole")
        object.__setattr__(self, "base64_cms", normalize_base64(self.base64_cms))

    def sha256(self) -> str:
        """The value ``domain:info`` returns as ``signatureHash`` (see :func:`signature_hash`)."""
        return signature_hash(self.base64_cms)

    def __repr__(self) -> str:
        return masked_repr(self, frozenset({"base64_cms"}))

    def __str__(self) -> str:
        """Java ``toString``: the wire values and :meth:`sha256`, never the signature itself."""
        return (
            f"DigitalSignature[actionType={self.action_type.wire}, "
            f"docSpecAlg={self.doc_spec_algorithm.wire}, signerRole={self.signer_role.wire}, "
            f"sha256={self.sha256()}]"
        )
