"""Profile-specific contact validation (Java ``ContactRules``)."""

from __future__ import annotations

from dataclasses import dataclass

from epp_library.commands.values import ResidenceDetails

__all__ = ["ContactRules"]


@dataclass(frozen=True, slots=True)
class ContactRules:
    """Whether a profile permits or requires contact residence details.

    Commands are profile-independent in Python, so the profile calls :meth:`validate` on
    ``ContactCreate.residence_details`` / ``ContactUpdate.residence_details()`` itself.
    """

    residence_allowed: bool = False
    residence_required: bool = False

    def __post_init__(self) -> None:
        if self.residence_required and not self.residence_allowed:
            raise ValueError("Required residence details must be allowed")

    @classmethod
    def standard(cls) -> ContactRules:
        """Standard rules that do not accept residence details."""
        return cls(False, False)

    def validate(self, residence: ResidenceDetails | None) -> None:
        """Checks whether supplied residence details satisfy this profile's policy.

        :raises ValueError: if details are disallowed or required details are absent
        """
        if not self.residence_allowed and residence is not None:
            raise ValueError("Selected profile does not support residenceDetails")
        if self.residence_required and residence is None:
            raise ValueError("Selected profile requires residenceDetails")
