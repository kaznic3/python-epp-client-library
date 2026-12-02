"""RFC 3915 Registry Grace Period ``rgp:update`` restore extension for ``domain:update``."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import ClassVar

from epp_library.commands import validation as v
from epp_library.commands.base import CommandExtension

__all__ = ["RgpOperation", "RgpReport", "RgpRestore"]


class RgpOperation(Enum):
    """``op`` attribute of ``rgp:restore``; the value is the wire form."""

    REQUEST = "request"
    REPORT = "report"

    @property
    def wire(self) -> str:
        """Lower-case XML attribute value."""
        wire: str = self.value
        return wire


def _instant(value: datetime | None, name: str) -> datetime:
    if value is None:
        raise ValueError(f"{name} is required")
    if not isinstance(value, datetime):
        raise TypeError(f"{name} must be a datetime")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} must be timezone-aware")
    return value


@dataclass(frozen=True, slots=True, kw_only=True)
class RgpReport:
    """RFC 3915 restore report (``rgp:report``); one or two statements are required."""

    pre_data: str
    post_data: str
    deleted_at: datetime
    restored_at: datetime
    reason: str
    statements: Sequence[str]
    other: str = ""

    def __post_init__(self) -> None:
        set_ = object.__setattr__
        set_(self, "pre_data", v.required(self.pre_data, "preData"))
        set_(self, "post_data", v.required(self.post_data, "postData"))
        _instant(self.deleted_at, "delTime")
        _instant(self.restored_at, "resTime")
        set_(self, "reason", v.required(self.reason, "resReason"))
        statements = tuple(
            v.required(value, "statement") for value in v.to_tuple(self.statements, "statements")
        )
        if not 1 <= len(statements) <= 2:
            raise ValueError("A restore report needs one or two statements")
        set_(self, "statements", statements)
        set_(self, "other", v.optional(self.other))


@dataclass(frozen=True, slots=True)
class RgpRestore(CommandExtension):
    """``rgp:restore``: only ``op=report`` carries a :class:`RgpReport`.

    Use :meth:`request` or :meth:`of_report` (Java ``RgpRestore.report``; renamed because
    ``report`` is the field name).
    """

    Operation: ClassVar[type[RgpOperation]] = RgpOperation
    Report: ClassVar[type[RgpReport]] = RgpReport

    operation: RgpOperation
    report: RgpReport | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.operation, RgpOperation):
            raise TypeError("operation must be RgpRestore.Operation")
        if (self.operation is RgpOperation.REPORT) != (self.report is not None):
            raise ValueError("Only op=report carries a restore report")

    @classmethod
    def request(cls) -> RgpRestore:
        """Restore request (``op="request"``)."""
        return cls(RgpOperation.REQUEST)

    @classmethod
    def of_report(cls, report: RgpReport) -> RgpRestore:
        """Restore report (``op="report"``)."""
        return cls(RgpOperation.REPORT, report)
