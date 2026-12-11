"""Port of ProfileTest: the profile version, the configuration form (server.profile) and lookup."""

from __future__ import annotations

from collections.abc import Set as AbstractSet
from pathlib import Path

import pytest

from eppclient import EppClientConfig, open_session
from eppclient.config import config_from_properties
from eppclient.profile import (
    BaseProfile,
    EppCodec,
    EppGreeting,
    ProfileMatch,
    ProfileRegistry,
)
from eppclient.profile.v1 import Profile


class _Profile(BaseProfile):
    """A profile with an arbitrary version."""

    def __init__(self, version: str) -> None:
        self._version = version

    @property
    def version(self) -> str:
        return self._version

    @property
    def codec(self) -> EppCodec:
        raise NotImplementedError

    @property
    def supported_operations(self) -> AbstractSet[str]:
        return frozenset()

    def match(self, greeting: EppGreeting) -> ProfileMatch:
        return ProfileMatch.success()


def test_version() -> None:
    """ProfileTest.version"""
    profile = Profile()
    assert profile.version == "v1"
    assert not hasattr(profile, "family")
    assert not hasattr(profile, "id")
    assert profile.codec.profile_version == "v1"
    assert str(profile) == "v1"
    assert repr(profile) == "Profile(v1)"


@pytest.mark.parametrize("value", ["v1", "V1", " v1 ", "\tv1\n"])
def test_matches_the_version_ignoring_case(value: str) -> None:
    """ProfileTest.matchesTheVersionIgnoringCase"""
    assert Profile().matches(value)


@pytest.mark.parametrize(
    "value",
    ["2026", " 2026 ", "kz:2026", "kz:v1", "v2", "", " ", "auto", "AUTO", "v1.0", None],
)
def test_other_settings_match_nothing(value: str | None) -> None:
    """ProfileTest.otherSettingsMatchNothing"""
    assert not Profile().matches(value)  # type: ignore[arg-type]


def test_version_is_compared_ignoring_case() -> None:
    profile = _Profile("Rel-A")
    assert profile.matches("Rel-A")
    assert profile.matches("rel-a")
    assert profile.matches(" REL-A ")
    assert not profile.matches("Rel-B")


def test_registry_finds_by_version() -> None:
    """ProfileRegistryTest.findResolvesSettings"""
    kz = Profile()
    test = _Profile("1")
    registry = ProfileRegistry.of(kz, test)
    assert registry.find("v1") is kz
    assert registry.find("V1") is kz
    assert registry.find("1") is test
    assert registry.find("2026") is None
    assert registry.find("kz:2026") is None
    assert registry.find("v2") is None
    assert registry.find("auto") is None
    assert registry.find(None) is None  # type: ignore[arg-type]


def test_registry_rejects_a_duplicate_version() -> None:
    with pytest.raises(ValueError, match="^Duplicate profile version v1$"):
        ProfileRegistry.of(Profile(), _Profile("v1"))


def test_registry_rejects_versions_differing_only_in_case() -> None:
    with pytest.raises(ValueError, match="^Duplicate profile version V1$"):
        ProfileRegistry.of(Profile(), _Profile("V1"))


def test_discovery_registers_the_profile() -> None:
    registry = ProfileRegistry.discover()
    profiles = registry.profiles()
    assert Profile() in profiles
    assert sum(profile.version == "v1" for profile in profiles) == 1
    assert registry.find("v1") == Profile()
    assert registry.find("V1") == Profile()
    assert registry.find("2026") is None
    assert registry.find("kz:2026") is None

def test_config_takes_the_profile_instance() -> None:
    """EppClientConfigTest.profilePinsThatExactProfile"""
    config = EppClientConfig(host="epp.example.kz", profile=Profile())

    assert config.profile == Profile()
    assert config.profile.version == "v1"
    assert config.with_changes(port=1700).profile is config.profile


def test_config_without_profile_leaves_it_unset() -> None:
    """EppClientConfigTest.nullProfileLeavesItUnset"""
    assert EppClientConfig(host="epp.example.kz").profile is None


def test_settings_resolve_the_profile_through_the_registry() -> None:
    """EppConfigFileTest.parseClientResolvesTheProfile"""
    test = _Profile("1")
    registry = ProfileRegistry.of(Profile(), test)
    for value in ("v1", " V1 "):
        config = config_from_properties(
            {"server.host": "h", "server.profile": value}, Path("."), registry
        )
        assert config.profile == Profile()
    config = config_from_properties(
        {"server.host": "h", "server.profile": "1"}, Path("."), registry
    )
    assert config.profile is test
    assert config_from_properties(
        {"server.host": "h", "server.profile": "v1"}, Path(".")
    ).profile == Profile()


@pytest.mark.parametrize("value", [None, "", " ", "auto", " AUTO "])
def test_settings_require_an_explicit_profile(value: str | None) -> None:
    """EppConfigFileTest.parseClientRequiresAnExplicitProfile"""
    properties = {"server.host": "h"}
    if value is not None:
        properties["server.profile"] = value

    with pytest.raises(
        ValueError, match="^server.profile is required: use a profile version such as v1$"
    ):
        config_from_properties(properties, Path("."), ProfileRegistry.of(Profile()))


@pytest.mark.parametrize("value", ["v2", "2026", "kz:2026", "kz:v1", "2027", "rfc:5730"])
def test_settings_refuse_an_unknown_profile(value: str) -> None:
    """EppConfigFileTest.parseClientRefusesAnUnknownProfile"""
    registry = ProfileRegistry.of(Profile(), _Profile("5730"))
    with pytest.raises(ValueError) as error:
        config_from_properties({"server.host": "h", "server.profile": value}, Path("."), registry)
    assert str(error.value) == f"Unknown EPP profile {value}; installed profiles: [5730, v1]"


@pytest.mark.parametrize("value", ["2026", " 2026 ", "kz:2026", " v2 "])
def test_settings_refuse_an_unknown_profile_with_the_kz_registry(value: str) -> None:
    with pytest.raises(ValueError) as error:
        config_from_properties(
            {"server.host": "h", "server.profile": value},
            Path("."),
            ProfileRegistry.of(Profile()),
        )
    assert str(error.value) == (
        f"Unknown EPP profile {value.strip()}; installed profiles: [v1]"
    )


def test_session_refuses_a_config_without_profile() -> None:
    """EppClientSessionTest.missingProfileIsRefusedBeforeConnecting"""
    with pytest.raises(ValueError, match="Explicit server.profile is required"):
        open_session(EppClientConfig(host="127.0.0.1", port=1))
