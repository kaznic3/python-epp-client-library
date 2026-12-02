"""Profile strategy: greeting capabilities, profile identifiers, registry and selection.

A profile combines compatibility rules, command validation and a wire codec for one
registry generation through the ``EppCodec`` interface.
"""

from __future__ import annotations

import importlib
import logging
import re
from collections.abc import Iterable, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from importlib.metadata import entry_points
from typing import Any, Protocol, runtime_checkable

from epp_library._compat import is_blank, java_trim
from epp_library.errors import ProfileSelectionError
from epp_library.results import EppReply

__all__ = [
    "BUILTIN_PROFILES",
    "ENTRY_POINT_GROUP",
    "BaseProfile",
    "Candidate",
    "CommandLike",
    "EppCodec",
    "EppGreeting",
    "EppProfile",
    "ProfileId",
    "ProfileMatch",
    "ProfilePreference",
    "ProfileRegistry",
    "ProfileSelectionReport",
    "ProfileSelector",
    "Selection",
]

_log = logging.getLogger(__name__)

ENTRY_POINT_GROUP = "epp_library.profiles"
"""Entry point group scanned by :meth:`ProfileRegistry.discover`."""

BUILTIN_PROFILES: tuple[str, ...] = ("epp_library.registry.profile:RegistryProfile",)
"""Profiles shipped with the package, loaded even when entry points are not installed."""


@dataclass(frozen=True, slots=True)
class EppGreeting:
    """Capabilities advertised by the server before login (sets are frozen copies)."""

    server_id: str
    versions: frozenset[str]
    languages: frozenset[str]
    object_uris: frozenset[str]
    extension_uris: frozenset[str]

    def __post_init__(self) -> None:
        if self.server_id is None:
            object.__setattr__(self, "server_id", "")
        for name in ("versions", "languages", "object_uris", "extension_uris"):
            values = frozenset(getattr(self, name))
            if any(not isinstance(value, str) for value in values):
                raise TypeError(f"{name} must contain strings only")
            object.__setattr__(self, name, values)


@dataclass(frozen=True, slots=True)
class ProfileId:
    """Stable identifier of one exact registry profile, such as ``registry:2026``.

    Both parts are Java-trimmed and must not be blank.
    """

    family: str
    version: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "family", _require_part(self.family, "family"))
        object.__setattr__(self, "version", _require_part(self.version, "version"))

    @classmethod
    def parse(cls, value: str) -> ProfileId:
        """Parses the ``family:version`` form (exactly one colon, both parts non-empty)."""
        if value is None:
            raise TypeError("value")
        separator = value.find(":")
        if separator < 1 or separator == len(value) - 1 or value.find(":", separator + 1) >= 0:
            raise ValueError(f"Profile must have form family:version: {value}")
        return cls(value[:separator], value[separator + 1 :])

    def __str__(self) -> str:
        return f"{self.family}:{self.version}"


def _require_part(value: str, name: str) -> str:
    if value is None:
        raise TypeError(name)
    normalized = java_trim(value)
    if not normalized:
        raise ValueError(f"{name} must not be blank")
    return normalized


_LABEL = re.compile(r"[vV][1-9][0-9]*")


@dataclass(frozen=True, slots=True)
class ProfilePreference:
    """Explicit profile selection; ``pinned is None`` is the legacy ``auto`` value.

    Sessions refuse the automatic preference before opening a socket.
    """

    pinned: ProfileId | None = None

    @classmethod
    def auto(cls) -> ProfilePreference:
        """The unpinned preference (kept for configuration defaults only)."""
        return cls(None)

    @classmethod
    def of(cls, profile_id: ProfileId) -> ProfilePreference:
        """Pins one exact profile or a ``family:label`` alias (Java ``pinned``)."""
        if profile_id is None:
            raise ValueError("Pinned profile is required")
        return cls(profile_id)

    @classmethod
    def parse(cls, value: str | None) -> ProfilePreference:
        """Parses ``server.profile``: a label such as ``v1`` (registry family) or ``family:version``.

        Raises ``ValueError`` for ``None``, blank, ``auto`` or malformed text.
        """
        if value is None or is_blank(value) or java_trim(value).lower() == "auto":
            raise ValueError(
                "server.profile is required: use v1 or an exact ID such as registry:2026"
            )
        requested = java_trim(value)
        if _LABEL.fullmatch(requested):
            return cls.of(ProfileId("registry", requested.lower()))
        return cls.of(ProfileId.parse(requested))

    @property
    def automatic(self) -> bool:
        """Whether no profile is pinned."""
        return self.pinned is None

    def __str__(self) -> str:
        return "auto" if self.pinned is None else str(self.pinned)


@dataclass(frozen=True, slots=True)
class ProfileMatch:
    """Compatibility decision with operator-readable reasons."""

    compatible: bool
    reasons: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "reasons", _strings(self.reasons, "reasons"))

    @classmethod
    def success(cls) -> ProfileMatch:
        """A compatible decision without reasons."""
        return cls(True, ())

    @classmethod
    def incompatible(cls, *reasons: str) -> ProfileMatch:
        """An incompatible decision with explanations."""
        return cls(False, reasons)


def _strings(values: Iterable[str], name: str) -> tuple[str, ...]:
    result = tuple(values)
    if any(value is None for value in result):
        raise TypeError(f"{name} must not contain None")
    return result


@dataclass(frozen=True, slots=True)
class ProfileSelectionReport:
    """Structured explanation of profile selection or refusal."""

    @dataclass(frozen=True, slots=True)
    class Candidate:
        """Profile candidate and its compatibility result."""

        id: ProfileId
        compatible: bool
        reasons: tuple[str, ...] = ()

        def __post_init__(self) -> None:
            object.__setattr__(self, "reasons", _strings(self.reasons, "reasons"))

    greeting: EppGreeting
    preference: ProfilePreference | None
    candidates: tuple[ProfileSelectionReport.Candidate, ...]
    selected: ProfileId | None
    message: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "candidates", tuple(self.candidates))


Candidate = ProfileSelectionReport.Candidate


@runtime_checkable
class CommandLike(Protocol):
    """What the session layer needs from a command (``epp_library.commands.base.EppCommand``)."""

    @property
    def operation(self) -> str:
        """Wire operation in ``object:verb`` form, e.g. ``domain:info`` or ``session:poll``."""
        ...

    @property
    def object_type(self) -> str:
        """Part of the operation before the colon."""
        ...


class EppCodec(Protocol):
    """XML encoder and decoder bound to one profile (Java ``EppCodec``)."""

    def marshal(self, command: Any, greeting: EppGreeting) -> str:
        """Encodes a validated command into a complete EPP document with a fresh clTRID."""
        ...

    def unmarshal(self, xml: str, command: Any, greeting: EppGreeting) -> EppReply[Any]:
        """Decodes the reply to ``command``; raises on undecodable XML."""
        ...

    def unmarshal_session(self, xml: str) -> EppReply[None]:
        """Decodes a session-level reply (login, logout, raw XML) without object data."""
        ...


class EppProfile(Protocol):
    """Strategy combining compatibility rules, command validation and wire codec."""

    @property
    def id(self) -> ProfileId:
        """Stable ``family:version`` identifier."""
        ...

    @property
    def version_label(self) -> str:
        """User-facing generation label such as ``v1``."""
        ...

    @property
    def epp_version(self) -> str:
        """Baseline EPP protocol version, normally ``1.0``."""
        ...

    def match(self, greeting: EppGreeting) -> ProfileMatch:
        """Decides whether this profile can talk to the server that sent the greeting."""
        ...

    @property
    def codec(self) -> EppCodec:
        """XML encoder and decoder of this profile."""
        ...

    @property
    def supported_operations(self) -> AbstractSet[str]:
        """Operations (``object:verb``) this profile can encode and decode."""
        ...

    def validate(self, command: Any) -> None:
        """Profile-specific command checks; raises ``ValueError`` for an invalid command."""
        ...

    def login_object_uris(self, greeting: EppGreeting) -> Sequence[str]:
        """Object namespaces requested in the login ``<svcs>``."""
        ...

    def login_extension_uris(self, greeting: EppGreeting) -> Sequence[str]:
        """Extension namespaces requested in the login ``<svcExtension>``."""
        ...

    def hello_request(self) -> str:
        """Complete keep-alive hello document."""
        ...


class BaseProfile:
    """Optional base with the Java ``EppProfile`` default methods.

    Subclasses provide ``id``, ``match``, ``codec``, ``supported_operations`` and may override
    the rest.
    """

    @property
    def id(self) -> ProfileId:
        raise NotImplementedError

    @property
    def version_label(self) -> str:
        """Defaults to the identifier version."""
        return self.id.version

    @property
    def epp_version(self) -> str:
        return "1.0"

    def validate(self, command: Any) -> None:
        """No additional checks by default."""

    def login_object_uris(self, greeting: EppGreeting) -> Sequence[str]:
        """Contact is always requested; domain only when the server advertises it."""
        from epp_library.xml.names import CONTACT_NS, DOMAIN_NS

        if DOMAIN_NS in greeting.object_uris:
            return (CONTACT_NS, DOMAIN_NS)
        return (CONTACT_NS,)

    def login_extension_uris(self, greeting: EppGreeting) -> Sequence[str]:
        """No extensions by default."""
        return ()

    def hello_request(self) -> str:
        """RFC 5730 section 2.3 hello."""
        from epp_library.xml.session_xml import hello

        return hello()


class ProfileRegistry:
    """Immutable registry of installed profiles."""

    __slots__ = ("_profiles",)

    def __init__(self, profiles: Iterable[EppProfile]) -> None:
        indexed: dict[ProfileId, EppProfile] = {}
        for profile in profiles:
            if profile.id in indexed:
                raise ValueError(f"Duplicate profile {profile.id}")
            for installed in indexed.values():
                if (
                    installed.id.family == profile.id.family
                    and installed.version_label == profile.version_label
                ):
                    raise ValueError(
                        f"Duplicate profile label {profile.id.family}:{profile.version_label}"
                    )
            indexed[profile.id] = profile
        if not indexed:
            raise ValueError("No EPP profiles are installed")
        self._profiles = indexed

    @classmethod
    def of(cls, *profiles: EppProfile) -> ProfileRegistry:
        """Registry from explicit profiles, mainly for tests and embedding."""
        return cls(profiles)

    @classmethod
    def discover(cls) -> ProfileRegistry:
        """Profiles from entry points ``epp_library.profiles`` plus the built-in profiles.

        An entry point may name a profile class (instantiated without arguments) or a profile
        instance. Entry points whose module or attribute cannot be imported are skipped with a
        warning. Raises ``ValueError`` when nothing is installed or an id/label repeats.
        """
        found: list[EppProfile] = []
        seen: set[int] = set()
        targets: list[tuple[str, Any]] = []
        for entry in entry_points(group=ENTRY_POINT_GROUP):
            try:
                targets.append((entry.value, entry.load()))
            except (ImportError, AttributeError) as error:
                _log.warning("Skipping EPP profile entry point %s: %s", entry.value, error)
        for reference in BUILTIN_PROFILES:
            loaded = _load_reference(reference)
            if loaded is not None:
                targets.append((reference, loaded))
        for _reference, target in targets:
            if id(target) in seen:
                continue
            seen.add(id(target))
            profile = target() if isinstance(target, type) else target
            found.append(profile)
        return cls(found)

    def profiles(self) -> tuple[EppProfile, ...]:
        """Installed profiles in registration order."""
        return tuple(self._profiles.values())

    def find(self, profile_id: ProfileId) -> EppProfile | None:
        """Exact identifier first, then the same family with ``version_label == id.version``."""
        exact = self._profiles.get(profile_id)
        if exact is not None:
            return exact
        for profile in self._profiles.values():
            if (
                profile.id.family == profile_id.family
                and profile.version_label == profile_id.version
            ):
                return profile
        return None

    def __repr__(self) -> str:
        return f"ProfileRegistry({[str(key) for key in self._profiles]})"


def _load_reference(reference: str) -> Any:
    module_name, _, attribute = reference.partition(":")
    try:
        module = importlib.import_module(module_name)
        return getattr(module, attribute)
    except (ImportError, AttributeError) as error:
        _log.debug("Built-in EPP profile %s is not available: %s", reference, error)
        return None


@dataclass(frozen=True, slots=True)
class Selection:
    """The profile chosen for a greeting and the report explaining the choice."""

    profile: EppProfile
    report: ProfileSelectionReport


class ProfileSelector:
    """Resolves the explicitly configured profile and validates it against the greeting.

    Profile priority is not used: the pinned profile is the only candidate for selection.
    """

    def select(
        self,
        greeting: EppGreeting,
        registry: ProfileRegistry,
        preference: ProfilePreference | None,
    ) -> Selection:
        """Raises :class:`ProfileSelectionError` when no profile is pinned, it is not installed,
        or it is incompatible with the greeting."""
        candidates: list[ProfileSelectionReport.Candidate] = []
        for profile in registry.profiles():
            match = profile.match(greeting)
            candidates.append(Candidate(profile.id, match.compatible, match.reasons))
        candidates.sort(key=lambda candidate: str(candidate.id))

        def failure(message: str) -> ProfileSelectionError:
            return ProfileSelectionError(
                ProfileSelectionReport(greeting, preference, tuple(candidates), None, message)
            )

        if preference is None or preference.pinned is None:
            raise failure("Explicit server.profile is required")
        selected = registry.find(preference.pinned)
        if selected is None:
            installed = sorted(
                f"{profile.version_label} ({profile.id})" for profile in registry.profiles()
            )
            raise failure(
                f"Unknown EPP profile {preference}; installed profiles: [{', '.join(installed)}]"
            )
        match = selected.match(greeting)
        if not match.compatible:
            raise failure(
                f"Profile {selected.version_label} ({selected.id}) is incompatible with the "
                f"server: {'; '.join(match.reasons)}"
            )
        report = ProfileSelectionReport(
            greeting,
            preference,
            tuple(candidates),
            selected.id,
            f"Selected EPP profile {selected.id}",
        )
        return Selection(selected, report)
