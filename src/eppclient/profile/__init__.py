"""Profile strategy: greeting capabilities, profiles, registry and selection.

A profile combines compatibility rules, command validation and a wire codec for one
registry generation through the ``EppCodec`` interface.
"""

from __future__ import annotations

import importlib
import logging
from collections.abc import Iterable, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from importlib.metadata import entry_points
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from eppclient._compat import java_trim
from eppclient.errors import ProfileSelectionError
from eppclient.results import EppReply

if TYPE_CHECKING:
    from eppclient.command.rules import ContactRules

__all__ = [
    "BUILTIN_PROFILES",
    "ENTRY_POINT_GROUP",
    "BaseProfile",
    "Candidate",
    "CommandLike",
    "EppCodec",
    "EppGreeting",
    "Profile",
    "ProfileMatch",
    "ProfileRegistry",
    "ProfileSelectionReport",
    "ProfileSelector",
    "Selection",
]

_log = logging.getLogger(__name__)

ENTRY_POINT_GROUP = "eppclient.profiles"
"""Entry point group scanned by :meth:`ProfileRegistry.discover`."""

BUILTIN_PROFILES: tuple[str, ...] = ("eppclient.profile.v1.profile:Profile",)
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
        """Profile candidate (its :attr:`Profile.version`) and its compatibility result."""

        version: str
        compatible: bool
        reasons: tuple[str, ...] = ()

        def __post_init__(self) -> None:
            object.__setattr__(self, "reasons", _strings(self.reasons, "reasons"))

    greeting: EppGreeting
    requested: str | None
    candidates: tuple[ProfileSelectionReport.Candidate, ...]
    selected: str | None
    message: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "candidates", tuple(self.candidates))


Candidate = ProfileSelectionReport.Candidate


@runtime_checkable
class CommandLike(Protocol):
    """What the session layer needs from a command (``commands.base.EppCommand``)."""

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


class Profile(Protocol):
    """Strategy combining compatibility rules, command validation and wire codec."""

    @property
    def version(self) -> str:
        """Profile version such as ``v1``, unique ignoring case; the ``server.profile`` value."""
        ...

    def matches(self, setting: str) -> bool:
        """Whether a configuration value (``server.profile``) names this profile."""
        ...

    @property
    def epp_version(self) -> str:
        """Baseline EPP protocol version, normally ``1.0``."""
        ...

    @property
    def priority(self) -> int:
        """Orders profiles; higher values are preferred by tools that list
        them (Java ``Profile.priority``). Session selection does not use it."""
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

    @property
    def contact_rules(self) -> ContactRules:
        """Whether contact commands may or must carry residence details (Java
        ``EppCommandFactory.contactRules``)."""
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
    """Optional base with the Java ``Profile`` default methods.

    Subclasses provide ``version``, ``match``, ``codec``, ``supported_operations`` and may
    override the rest.
    """

    @property
    def version(self) -> str:
        raise NotImplementedError

    def matches(self, setting: str) -> bool:
        """Whether ``setting`` names this profile; surrounding whitespace is ignored.

        True when ``setting`` equals :attr:`version` ignoring case; anything else (``None``,
        blank, ``auto``) does not match.
        """
        if setting is None:
            return False
        return java_trim(setting).lower() == self.version.lower()

    @property
    def epp_version(self) -> str:
        return "1.0"

    @property
    def priority(self) -> int:
        """``0`` by default; profiles order their generations by this value."""
        return 0

    @property
    def contact_rules(self) -> ContactRules:
        """Standard rules by default: residence details are refused."""
        from eppclient.command.rules import ContactRules

        return ContactRules.standard()

    def validate(self, command: Any) -> None:
        """Applies :attr:`contact_rules` to the residence details of ``contact:create`` and
        ``contact:update`` (Java builders apply the factory's rules); nothing else by default.

        :raises ValueError: if the residence details break the contact rules
        """
        from eppclient.command.contact import ContactCreate, ContactUpdate

        if isinstance(command, ContactCreate):
            self.contact_rules.validate(command.residence_details)
        elif isinstance(command, ContactUpdate):
            self.contact_rules.validate(command.residence_details())

    def login_object_uris(self, greeting: EppGreeting) -> Sequence[str]:
        """Contact is always requested; domain only when the server advertises it."""
        from eppclient.xml.names import CONTACT_NS, DOMAIN_NS

        if DOMAIN_NS in greeting.object_uris:
            return (CONTACT_NS, DOMAIN_NS)
        return (CONTACT_NS,)

    def login_extension_uris(self, greeting: EppGreeting) -> Sequence[str]:
        """No extensions by default."""
        return ()

    def hello_request(self) -> str:
        """RFC 5730 section 2.3 hello."""
        from eppclient.xml.session_xml import hello

        return hello()

    def __str__(self) -> str:
        return self.version

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.version})"


class ProfileRegistry:
    """Immutable registry of installed profiles."""

    __slots__ = ("_profiles",)

    def __init__(self, profiles: Iterable[Profile]) -> None:
        indexed: dict[str, Profile] = {}
        for profile in profiles:
            for installed in indexed:
                if installed.lower() == profile.version.lower():
                    raise ValueError(f"Duplicate profile version {profile.version}")
            indexed[profile.version] = profile
        if not indexed:
            raise ValueError("No EPP profiles are installed")
        self._profiles = indexed

    @classmethod
    def of(cls, *profiles: Profile) -> ProfileRegistry:
        """Registry from explicit profiles, mainly for tests and embedding."""
        return cls(profiles)

    @classmethod
    def discover(cls) -> ProfileRegistry:
        """Profiles from entry points ``eppclient.profiles`` plus the built-in profiles.

        An entry point may name a profile instance or a profile class, which is instantiated
        without arguments; a class named by both an entry point and the built-in list is
        instantiated once. Entry points whose module or attribute cannot be imported are skipped
        with a warning. Raises ``ValueError`` when nothing is installed or a version repeats
        (ignoring case).
        """
        targets: list[Any] = []
        for entry in entry_points(group=ENTRY_POINT_GROUP):
            try:
                targets.append(entry.load())
            except (ImportError, AttributeError) as error:
                _log.warning("Skipping EPP profile entry point %s: %s", entry.value, error)
        for reference in BUILTIN_PROFILES:
            loaded = _load_reference(reference)
            if loaded is not None:
                targets.append(loaded)
        found: list[Profile] = []
        seen: set[int] = set()
        for target in targets:
            if id(target) in seen:
                continue
            seen.add(id(target))
            found.append(target() if isinstance(target, type) else target)
        return cls(found)

    def profiles(self) -> tuple[Profile, ...]:
        """Installed profiles in registration order."""
        return tuple(self._profiles.values())

    def find(self, setting: str) -> Profile | None:
        """The profile a configuration value (``server.profile``) names, via
        :meth:`Profile.matches`: the first match in registration order, or ``None``."""
        for profile in self._profiles.values():
            if profile.matches(setting):
                return profile
        return None

    def __repr__(self) -> str:
        return f"ProfileRegistry({list(self._profiles)})"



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

    profile: Profile
    report: ProfileSelectionReport


class ProfileSelector:
    """Validates the explicitly configured profile against the greeting.

    Profile priority is not used: the pinned profile is the only candidate for selection; the
    registry profiles are evaluated for the report.
    """

    def select(
        self,
        greeting: EppGreeting,
        registry: ProfileRegistry,
        requested: Profile | None,
    ) -> Selection:
        """Raises :class:`ProfileSelectionError` when no profile is pinned or it is incompatible
        with the greeting."""
        candidates: list[ProfileSelectionReport.Candidate] = []
        for profile in registry.profiles():
            match = profile.match(greeting)
            candidates.append(Candidate(profile.version, match.compatible, match.reasons))
        candidates.sort(key=lambda candidate: candidate.version)
        requested_version = None if requested is None else requested.version

        def failure(message: str) -> ProfileSelectionError:
            return ProfileSelectionError(
                ProfileSelectionReport(greeting, requested_version, tuple(candidates), None, message)
            )

        if requested is None:
            raise failure("Explicit server.profile is required")
        selected = requested
        match = selected.match(greeting)
        if not match.compatible:
            raise failure(
                f"Profile {selected.version} is incompatible with the "
                f"server: {'; '.join(match.reasons)}"
            )
        report = ProfileSelectionReport(
            greeting,
            requested_version,
            tuple(candidates),
            selected.version,
            f"Selected EPP profile {selected.version}",
        )
        return Selection(selected, report)
