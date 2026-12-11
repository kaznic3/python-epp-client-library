"""Connection settings (Java ``EppClientConfig``) and their properties files (``EppConfigFile``)."""

from __future__ import annotations

import os
import re
import threading
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import timedelta
from pathlib import Path
from typing import Any

from eppclient._compat import is_blank, java_trim
from eppclient.command.base import masked_repr
from eppclient.profile import Profile, ProfileRegistry
from eppclient.properties import read_properties, write_properties

__all__ = [
    "MAX_TIMEOUT",
    "MIN_TIMEOUT",
    "STORE_TYPES",
    "EppClientConfig",
    "EppConfigFile",
    "TlsConfig",
    "config_file_of",
    "config_from_properties",
    "is_secret",
    "load_config",
    "replace_password",
    "secret_prefix",
    "secrets_file",
    "update_secrets",
]

MIN_TIMEOUT = timedelta(milliseconds=1)
MAX_TIMEOUT = timedelta(milliseconds=2_147_483_647)
STORE_TYPES = frozenset({"PKCS12", "PEM"})
"""Supported key/trust store formats. PEM: one file with certificates (and the private key for a
key store); PKCS12 requires the optional ``cryptography`` dependency."""

_JKS_HINT = (
    "JKS stores are not supported; convert with: keytool -importkeystore -srckeystore store.jks"
    " -srcstoretype JKS -destkeystore store.p12 -deststoretype PKCS12"
)


def _store_type(value: str | None, name: str) -> str:
    if value is None or is_blank(value):
        return "PKCS12"
    normalized = java_trim(value).upper()
    if normalized == "JKS":
        raise ValueError(f"{name}: {_JKS_HINT}")
    if normalized not in STORE_TYPES:
        raise ValueError(f"{name} must be PKCS12 or PEM, not {value}")
    return normalized


@dataclass(frozen=True, slots=True, repr=False)
class TlsConfig:
    """Optional key and trust stores; ``None`` paths mean system defaults.

    Without a trust store the system default CAs are trusted; without a key store no client
    certificate is sent. Hostname verification cannot be disabled.
    """

    key_store: Path | None = None
    key_store_password: str = ""
    key_store_type: str = "PKCS12"
    trust_store: Path | None = None
    trust_store_password: str = ""
    trust_store_type: str = "PKCS12"
    verify_hostname: bool = True

    def __post_init__(self) -> None:
        if not self.verify_hostname:
            raise ValueError("tls.verifyHostname must be true")
        if self.key_store is not None:
            object.__setattr__(self, "key_store", Path(self.key_store))
        if self.trust_store is not None:
            object.__setattr__(self, "trust_store", Path(self.trust_store))
        if self.key_store_password is None:
            object.__setattr__(self, "key_store_password", "")
        if self.trust_store_password is None:
            object.__setattr__(self, "trust_store_password", "")
        object.__setattr__(
            self, "key_store_type", _store_type(self.key_store_type, "tls.keyStoreType")
        )
        object.__setattr__(
            self, "trust_store_type", _store_type(self.trust_store_type, "tls.trustStoreType")
        )

    @classmethod
    def system_default(cls) -> TlsConfig:
        """System trust store, no client certificate, hostname verification on."""
        return cls()

    def __repr__(self) -> str:
        return masked_repr(self, frozenset({"key_store_password", "trust_store_password"}))


def _timeout(value: timedelta, name: str) -> timedelta:
    if not isinstance(value, timedelta):
        raise TypeError(f"{name} must be a timedelta")
    if value < MIN_TIMEOUT or value > MAX_TIMEOUT:
        raise ValueError(f"{name} must be between 1 and 2147483647 ms")
    return value


@dataclass(frozen=True, slots=True, repr=False)
class EppClientConfig:
    """Immutable connection settings.

    Defaults: port 700, TLS on, 10 s connect and 30 s read timeouts, system TLS stores and no
    profile. ``profile`` is the profile sessions use, usually a new profile such as
    ``eppclient.profile.v1.Profile()``; ``None`` leaves it unset, which sessions refuse. Plaintext
    requires
    ``allow_plaintext_for_ote=True``. ``repr`` masks the password.
    """

    host: str
    port: int = 700
    tls: bool = True
    allow_plaintext_for_ote: bool = False
    connect_timeout: timedelta = timedelta(seconds=10)
    read_timeout: timedelta = timedelta(seconds=30)
    login: str = ""
    password: str = field(default="")
    profile: Profile | None = None
    tls_config: TlsConfig = field(default_factory=TlsConfig.system_default)

    def __post_init__(self) -> None:
        if self.host is None or is_blank(self.host):
            raise ValueError("host must not be blank")
        object.__setattr__(self, "host", java_trim(self.host))
        if isinstance(self.port, bool) or not isinstance(self.port, int):
            raise TypeError("port must be an integer")
        if not 1 <= self.port <= 65_535:
            raise ValueError("Invalid port")
        if not self.tls and not self.allow_plaintext_for_ote:
            raise ValueError(
                "Plaintext EPP is disabled; OT&E requires explicit allowPlaintextForOte=true"
                " (allow_plaintext_for_ote=True, or server.allowPlaintextForOte=true in the"
                " .properties profile)"
            )
        _timeout(self.connect_timeout, "connectTimeout")
        _timeout(self.read_timeout, "readTimeout")
        if self.login is None:
            object.__setattr__(self, "login", "")
        if self.password is None:
            object.__setattr__(self, "password", "")
        if self.tls_config is None:
            raise TypeError("tlsConfig")

    def with_changes(self, **changes: Any) -> EppClientConfig:
        """Validated copy with some settings replaced (Java ``toBuilder()...build()``)."""
        return replace(self, **changes)

    def with_credentials(self, login: str, password: str) -> EppClientConfig:
        """Copy with other registrar credentials."""
        return replace(self, login=login, password=password)

    def __repr__(self) -> str:
        return masked_repr(self, frozenset({"password"}))


# --------------------------------------------------------------------------- properties files

_INT = re.compile(r"[+-]?\d+")


def _required(properties: Mapping[str, str], key: str) -> str:
    value = java_trim(properties.get(key, ""))
    if is_blank(value):
        raise ValueError(f"Missing property {key}")
    return value


def _integer(properties: Mapping[str, str], key: str, default: int) -> int:
    value = properties.get(key)
    if value is None or is_blank(value):
        return default
    text = java_trim(value)
    if _INT.fullmatch(text):
        number = int(text)
        if -(2**31) <= number <= 2**31 - 1:
            return number
    raise ValueError(f"Property {key} must be an integer")


def _boolean(properties: Mapping[str, str], key: str, default: bool) -> bool:
    value = properties.get(key)
    if value is None:
        return default
    text = java_trim(value).lower()
    if text == "true":
        return True
    if text == "false":
        return False
    raise ValueError(f"Property {key} must be true or false")


def _profile(value: str | None, registry: ProfileRegistry | None) -> Profile:
    """``server.profile``: the version (such as ``v1``, any case) of an installed profile;
    ``auto`` is refused."""
    if value is None or is_blank(value) or java_trim(value).lower() == "auto":
        raise ValueError("server.profile is required: use a profile version such as v1")
    profiles = registry if registry is not None else ProfileRegistry.discover()
    profile = profiles.find(value)
    if profile is None:
        installed = sorted(candidate.version for candidate in profiles.profiles())
        raise ValueError(
            f"Unknown EPP profile {java_trim(value)}; installed profiles: [{', '.join(installed)}]"
        )
    return profile


def _path(base: Path, value: str | None) -> Path | None:
    if value is None or is_blank(value):
        return None
    path = Path(java_trim(value))
    return Path(os.path.normpath(path if path.is_absolute() else base / path))


def config_from_properties(
    properties: Mapping[str, str],
    tls_base: str | os.PathLike[str],
    registry: ProfileRegistry | None = None,
) -> EppClientConfig:
    """Java ``EppConfigFile.parseClient``: ``server.*``, ``credentials.*`` and ``tls.*`` keys.

    Relative key/trust store paths resolve against ``tls_base``. Booleans accept only
    ``true``/``false`` (any case). ``server.profile`` is resolved through ``registry``
    (default :meth:`ProfileRegistry.discover`). Raises ``ValueError`` for a missing or invalid
    value or an unknown profile.
    """
    if properties is None:
        raise TypeError("properties")
    if tls_base is None:
        raise TypeError("tlsBase")
    base = Path(tls_base)
    tls = TlsConfig(
        _path(base, properties.get("tls.keyStore")),
        properties.get("tls.keyStorePassword", ""),
        properties.get("tls.keyStoreType", "PKCS12"),
        _path(base, properties.get("tls.trustStore")),
        properties.get("tls.trustStorePassword", ""),
        properties.get("tls.trustStoreType", "PKCS12"),
        _boolean(properties, "tls.verifyHostname", True),
    )
    return EppClientConfig(
        host=_required(properties, "server.host"),
        port=_integer(properties, "server.port", 700),
        tls=_boolean(properties, "server.tls", True),
        allow_plaintext_for_ote=_boolean(properties, "server.allowPlaintextForOte", False),
        connect_timeout=timedelta(
            milliseconds=_integer(properties, "server.connectTimeoutMillis", 10_000)
        ),
        read_timeout=timedelta(
            milliseconds=_integer(properties, "server.readTimeoutMillis", 30_000)
        ),
        login=properties.get("credentials.login", ""),
        password=properties.get("credentials.password", ""),
        profile=_profile(properties.get("server.profile"), registry),
        tls_config=tls,
    )


def is_secret(key: str) -> bool:
    """Identifies credentials and other sensitive settings."""
    lower = key.lower()
    return (
        lower.startswith("credentials.")
        or "password" in lower
        or "secret" in lower
        or lower.endswith("token")
        or lower.endswith("apikey")
        or lower.endswith("authinfo")
    )


def _normalized(path: str | os.PathLike[str]) -> Path:
    return Path(os.path.normpath(Path(path).absolute()))


def secrets_file(profile: str | os.PathLike[str]) -> Path:
    """``secrets.properties`` of an installation: next to the profile, or above ``profiles/``."""
    parent = _normalized(profile).parent
    return (parent.parent if parent.name == "profiles" else parent) / "secrets.properties"


def secret_prefix(profile: str | os.PathLike[str]) -> str:
    """Secret-key namespace ``profile.<profile-name>.`` derived from the profile filename."""
    name = re.sub(r"(?i)\.properties$", "", Path(profile).name, count=1)
    return f"profile.{name}."


@dataclass(frozen=True, slots=True, repr=False)
class EppConfigFile:
    """A loaded server profile: source path, validated client config and merged properties.

    ``properties`` includes credentials; keep it out of diagnostics. ``repr`` hides them.
    """

    source: Path
    client: EppClientConfig
    properties: Mapping[str, str]

    def __repr__(self) -> str:
        return masked_repr(self, frozenset({"properties"}), "<sensitive>")


def load_config(
    path: str | os.PathLike[str], registry: ProfileRegistry | None = None
) -> EppConfigFile:
    """Java ``EppConfigFile.load``: a server profile whose credentials live in
    ``secrets.properties`` under the ``profile.<name>.`` prefix. ``registry`` resolves
    ``server.profile`` (default :meth:`ProfileRegistry.discover`).

    Raises ``ValueError`` if the profile itself contains a secret setting, a required key is
    missing or a value is invalid; ``OSError`` if a file cannot be read.
    """
    normalized = _normalized(path)
    properties = read_properties(normalized)
    for key in properties:
        if is_secret(key):
            raise ValueError("Profile credentials must be stored in secrets.properties")
    secrets = secrets_file(normalized)
    if secrets.is_file():
        values = read_properties(secrets)
        prefix = secret_prefix(normalized)
        for key, value in values.items():
            if key.startswith(prefix) and is_secret(key[len(prefix) :]):
                properties[key[len(prefix) :]] = value
    return EppConfigFile(
        normalized,
        config_from_properties(properties, normalized.parent, registry),
        dict(properties),
    )


def config_file_of(
    source: str | os.PathLike[str],
    properties: Mapping[str, str],
    registry: ProfileRegistry | None = None,
) -> EppConfigFile:
    """Java ``EppConfigFile.of``: settings that already include the credentials."""
    normalized = _normalized(source)
    copy = dict(properties)
    return EppConfigFile(
        normalized, config_from_properties(copy, normalized.parent, registry), copy
    )


_SECRETS_LOCK = threading.Lock()


def update_secrets(profile: str | os.PathLike[str], updates: Mapping[str, str]) -> None:
    """Updates one profile's secrets while preserving other profiles' saved values."""
    with _SECRETS_LOCK:
        file = secrets_file(profile)
        values = read_properties(file) if file.is_file() else {}
        prefix = secret_prefix(profile)
        for key, value in updates.items():
            if not is_secret(key):
                raise ValueError(f"Not a secret setting: {key}")
            values[prefix + key] = value
        write_properties(file, values)


def replace_password(source: str | os.PathLike[str], new_password: str) -> None:
    """Saves a registry-accepted password only in ``secrets.properties``.

    Raises ``ValueError`` for an empty password and ``SessionStateError`` when the profile has no
    saved password.
    """
    from eppclient.errors import SessionStateError

    if not new_password:
        raise ValueError("New password is required")
    with _SECRETS_LOCK:
        file = secrets_file(source)
        values = read_properties(file)
        key = secret_prefix(source) + "credentials.password"
        if key not in values:
            raise SessionStateError("Saved profile password is missing")
        values[key] = new_password
        write_properties(file, values)
