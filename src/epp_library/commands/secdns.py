"""RFC 5910 secDNS data and the ``secDNS:create``/``secDNS:update`` command extensions."""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import ClassVar

from epp_library.commands import validation as v
from epp_library.commands.base import CommandExtension
from epp_library.dnssec import DnssecRules

__all__ = ["DsData", "KeyData", "SecDnsCreate", "SecDnsUpdate"]

_BASE64 = re.compile(r"[A-Za-z0-9+/]*(={0,2})")
_HEX_PAIRS = re.compile(r"(?:[0-9a-fA-F]{2})+")


def _decode_base64(text: str) -> bytes:
    """``Base64.getDecoder().decode``: RFC 4648 alphabet, padding optional but valid if present."""
    match = _BASE64.fullmatch(text)
    if match is None:
        raise ValueError("Illegal base64 character")
    padding = len(match.group(1))
    data_length = len(text) - padding
    if padding and len(text) % 4 != 0:
        raise ValueError("Input byte array has wrong 4-byte ending unit")
    if data_length % 4 == 1:
        raise ValueError("Last unit does not have at least 2 bits")
    if padding and data_length % 4 + padding != 4:
        raise ValueError("Input byte array has incorrect ending byte")
    body = text[:data_length]
    try:
        return base64.b64decode(body + "=" * (-len(body) % 4), validate=True)
    except binascii.Error as error:
        raise ValueError(str(error)) from error


def _check_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int")
    return value


@dataclass(frozen=True, slots=True)
class KeyData:
    """RFC 5910 ``secDNS:keyData``: the DNSKEY RDATA of RFC 4034 section 2.

    The Zone Key flag (256) must be set; 257 also sets the Secure Entry Point bit (KSK). The
    protocol is always 3. ``public_key`` is Base64 with whitespace removed.
    """

    ZONE_KEY: ClassVar[int] = 0x0100
    """Zone Key flag (bit 7); required in every DNSKEY sent to the registry."""
    SECURE_ENTRY_POINT: ClassVar[int] = 0x0001
    """Secure Entry Point flag (bit 15), set for a key signing key."""

    flags: int
    protocol: int
    algorithm: int
    public_key: str

    def __post_init__(self) -> None:
        DnssecRules.check_unsigned_short(_check_int(self.flags, "flags"), "flags")
        if self.flags & self.ZONE_KEY == 0:
            raise ValueError("DNSKEY flags must have the Zone Key bit (256)")
        if _check_int(self.protocol, "protocol") != 3:
            raise ValueError("DNSKEY protocol must be 3 (RFC 4034 2.1.2)")
        DnssecRules.check_algorithm(_check_int(self.algorithm, "algorithm"))
        public_key = v.JAVA_WHITESPACE.sub("", v.required(self.public_key, "pubKey"))
        try:
            decoded = _decode_base64(public_key)
        except ValueError as error:
            raise ValueError("pubKey must be Base64") from error
        if not decoded:
            raise ValueError("pubKey must be Base64")
        object.__setattr__(self, "public_key", public_key)

    def public_key_bytes(self) -> bytes:
        """The decoded public key."""
        return _decode_base64(self.public_key)


@dataclass(frozen=True, slots=True)
class DsData:
    """RFC 5910 ``secDNS:dsData``: a DS record (RFC 4034 section 5) for the delegation.

    Digest types: 1 SHA-1, 2 SHA-256, 3 GOST R 34.11-94, 4 SHA-384. The digest is normalised to
    upper-case hex without whitespace; known digest types must have their defined length.
    """

    key_tag: int
    algorithm: int
    digest_type: int
    digest: str
    key_data: KeyData | None = None

    def __post_init__(self) -> None:
        DnssecRules.check_unsigned_short(_check_int(self.key_tag, "keyTag"), "keyTag")
        DnssecRules.check_algorithm(_check_int(self.algorithm, "algorithm"))
        if not 1 <= _check_int(self.digest_type, "digestType") <= 255:
            raise ValueError("digestType must be 1..255")
        digest = v.JAVA_WHITESPACE.sub("", v.required(self.digest, "digest"))
        if not _HEX_PAIRS.fullmatch(digest):
            raise ValueError("digest must be hexadecimal")
        digest = digest.upper()
        expected = DnssecRules.digest_hex_length(self.digest_type)
        if expected > 0 and len(digest) != expected:
            raise ValueError(
                f"digest type {self.digest_type} requires {expected} hex characters, "
                f"got {len(digest)}"
            )
        object.__setattr__(self, "digest", digest)
        if self.key_data is not None and not isinstance(self.key_data, KeyData):
            raise TypeError("key_data must be KeyData")


def _max_sig_life(value: int | None) -> None:
    if value is not None and _check_int(value, "maxSigLife") < 1:
        raise ValueError("maxSigLife must be a positive number of seconds")


@dataclass(frozen=True, slots=True, kw_only=True)
class SecDnsCreate(CommandExtension):
    """RFC 5910 ``secDNS:create`` for ``domain:create``.

    Exactly one interface is used per command: DS data (optionally with key data) or key data
    alone.
    """

    max_sig_life: int | None = None
    ds_data: Sequence[DsData] = ()
    key_data: Sequence[KeyData] = ()

    def __post_init__(self) -> None:
        _max_sig_life(self.max_sig_life)
        ds_data = v.to_tuple(self.ds_data, "ds_data")
        key_data = v.to_tuple(self.key_data, "key_data")
        if bool(ds_data) == bool(key_data):
            raise ValueError("secDNS:create needs either dsData or keyData")
        object.__setattr__(self, "ds_data", ds_data)
        object.__setattr__(self, "key_data", key_data)

    @classmethod
    def ds(cls, *values: DsData) -> SecDnsCreate:
        """Publishes DS records without a signature lifetime."""
        return cls(ds_data=values)


@dataclass(frozen=True, slots=True, kw_only=True)
class SecDnsUpdate(CommandExtension):
    """RFC 5910 ``secDNS:update`` for ``domain:update``.

    ``remove_all`` sends ``<secDNS:all>true``; it cannot be combined with individual removals.
    ``urgent`` asks the server for a high priority change.
    """

    urgent: bool = False
    remove_all: bool = False
    remove_ds: Sequence[DsData] = ()
    remove_keys: Sequence[KeyData] = ()
    add_ds: Sequence[DsData] = ()
    add_keys: Sequence[KeyData] = ()
    max_sig_life: int | None = None

    def __post_init__(self) -> None:
        remove_ds = v.to_tuple(self.remove_ds, "remove_ds")
        remove_keys = v.to_tuple(self.remove_keys, "remove_keys")
        add_ds = v.to_tuple(self.add_ds, "add_ds")
        add_keys = v.to_tuple(self.add_keys, "add_keys")
        _max_sig_life(self.max_sig_life)
        if self.remove_all and (remove_ds or remove_keys):
            raise ValueError("secDNS:rem uses either all or a list of records")
        if (remove_ds or add_ds) and (remove_keys or add_keys):
            raise ValueError("Use either the DS data or the key data interface (RFC 5910 4.2)")
        if (
            not self.remove_all
            and not remove_ds
            and not remove_keys
            and not add_ds
            and not add_keys
            and self.max_sig_life is None
        ):
            raise ValueError("secDNS:update has no changes")
        object.__setattr__(self, "urgent", bool(self.urgent))
        object.__setattr__(self, "remove_all", bool(self.remove_all))
        object.__setattr__(self, "remove_ds", remove_ds)
        object.__setattr__(self, "remove_keys", remove_keys)
        object.__setattr__(self, "add_ds", add_ds)
        object.__setattr__(self, "add_keys", add_keys)

    @classmethod
    def add_ds_records(cls, *values: DsData) -> SecDnsUpdate:
        """Adds DS records (Java ``SecDnsUpdate.addDs``)."""
        return cls(add_ds=values)

    @classmethod
    def remove_ds_records(cls, *values: DsData) -> SecDnsUpdate:
        """Removes the listed DS records (Java ``SecDnsUpdate.removeDs``)."""
        return cls(remove_ds=values)

    @classmethod
    def remove_all_records(cls) -> SecDnsUpdate:
        """Removes all DNSSEC data of the domain (``secDNS:all``)."""
        return cls(remove_all=True)
