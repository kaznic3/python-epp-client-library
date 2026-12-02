"""DNSSEC value ranges and DS derivation (Java ``DnssecRules`` and ``DnssecTools``).

The key tag follows RFC 4034 appendix B and the DS digest RFC 4034 section 5.1.4: the owner name in
canonical wire form followed by the DNSKEY RDATA. GOST R 34.11-94 (digest type 3, RFC 5933) is not
provided by :mod:`hashlib`; such DS records must be computed by external DNSSEC tooling.

:class:`~epp_library.commands.KeyData` and :class:`~epp_library.commands.DsData` live in
:mod:`epp_library.commands.secdns` (as in Java's command package); they are imported lazily here to
keep the module graph acyclic.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from types import MappingProxyType
from typing import TYPE_CHECKING, ClassVar

from epp_library import idn

if TYPE_CHECKING:
    from epp_library.commands.secdns import DsData, KeyData

__all__ = ["DnssecRules", "DnssecTools", "canonical_name", "ds", "key_tag", "rdata"]


class DnssecRules:
    """Value ranges from RFC 4034 appendix A and RFC 5933 used by the secDNS models."""

    __slots__ = ()

    ALGORITHMS: ClassVar[Mapping[int, str]] = MappingProxyType(
        {
            1: "RSAMD5",
            3: "DSA",
            5: "RSASHA1",
            6: "DSA-NSEC3-SHA1",
            7: "RSASHA1-NSEC3-SHA1",
            8: "RSASHA256",
            10: "RSASHA512",
            12: "ECC-GOST",
            13: "ECDSAP256SHA256",
            14: "ECDSAP384SHA384",
            15: "ED25519",
            16: "ED448",
        }
    )
    """DNSSEC algorithm numbers and mnemonics; 12 is ECC-GOST from RFC 5933."""

    DIGEST_TYPES: ClassVar[Mapping[int, str]] = MappingProxyType(
        {1: "SHA-1", 2: "SHA-256", 3: "GOST R 34.11-94", 4: "SHA-384"}
    )
    """DS digest types: 1 SHA-1, 2 SHA-256, 3 GOST R 34.11-94 (RFC 5933), 4 SHA-384."""

    @staticmethod
    def check_unsigned_short(value: int, name: str) -> None:
        """Rejects values outside ``0..65535``."""
        if not 0 <= value <= 65_535:
            raise ValueError(f"{name} must be 0..65535")

    @staticmethod
    def check_algorithm(value: int) -> None:
        """0 and 255 are reserved (RFC 4034 A.1); 253/254 are private algorithms."""
        if not 1 <= value <= 254:
            raise ValueError("DNSSEC algorithm must be 1..254")

    @staticmethod
    def digest_hex_length(digest_type: int) -> int:
        """Expected hex length of a DS digest, or 0 when the digest type is not known here."""
        return {1: 40, 2: 64, 3: 64, 4: 96}.get(digest_type, 0)


_HASHES = {1: "sha1", 2: "sha256", 4: "sha384"}


def rdata(key: KeyData) -> bytes:
    """DNSKEY RDATA (RFC 4034 2.1): flags, protocol, algorithm, public key."""
    header = [(key.flags >> 8) & 0xFF, key.flags & 0xFF, key.protocol & 0xFF, key.algorithm & 0xFF]
    return bytes(header) + key.public_key_bytes()


def canonical_name(ascii_name: str) -> bytes:
    """Canonical wire form of a normalised (lower-case ASCII, no root dot) name."""
    output = bytearray()
    for label in ascii_name.split("."):
        if not label:
            continue
        data = label.encode("ascii")
        output.append(len(data))
        output += data
    output.append(0)
    return bytes(output)


def key_tag(key: KeyData) -> int:
    """RFC 4034 appendix B key tag, including the special RSAMD5 (algorithm 1) rule.

    :raises ValueError: if an RSAMD5 public key has fewer than three bytes
    """
    data = rdata(key)
    if key.algorithm == 1:
        public_key = key.public_key_bytes()
        if len(public_key) < 3:
            raise ValueError("RSAMD5 key is too short")
        return (public_key[-3] << 8) | public_key[-2]
    accumulator = 0
    for index, value in enumerate(data):
        accumulator += value if index & 1 else value << 8
    accumulator += (accumulator >> 16) & 0xFFFF
    return accumulator & 0xFFFF


def ds(domain: str, key: KeyData, digest_type: int) -> DsData:
    """Derives a DS record by hashing the canonical owner name followed by DNSKEY RDATA.

    :param domain: Unicode or ASCII owner domain name (normalised like every command name)
    :param key: DNSKEY to reference; it is embedded as ``key_data`` of the result
    :param digest_type: 1 SHA-1, 2 SHA-256 or 4 SHA-384
    :returns: DS data with an upper-case hexadecimal digest
    :raises NotImplementedError: for digest type 3 (GOST), like Java's
        ``UnsupportedOperationException``
    :raises ValueError: if the domain or digest type is invalid
    """
    from epp_library.commands.secdns import DsData

    if digest_type == 3:
        raise NotImplementedError(
            "GOST R 34.11-94 digests (RFC 5933) are not available in hashlib;"
            " compute the DS with DNSSEC tooling"
        )
    algorithm = _HASHES.get(digest_type)
    if algorithm is None:
        raise ValueError(f"Unknown DS digest type {digest_type}")
    digest = hashlib.new(algorithm)
    digest.update(canonical_name(idn.normalize(domain, "domain name")))
    digest.update(rdata(key))
    return DsData(key_tag(key), key.algorithm, digest_type, digest.hexdigest().upper(), key)


class DnssecTools:
    """Namespace mirroring the Java ``DnssecTools`` utility class."""

    __slots__ = ()

    key_tag = staticmethod(key_tag)
    ds = staticmethod(ds)
    rdata = staticmethod(rdata)
    canonical_name = staticmethod(canonical_name)
