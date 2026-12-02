"""RFC 5730 ``poll`` command."""

from __future__ import annotations

from dataclasses import dataclass
from typing import ClassVar

from epp_library.commands import validation as v
from epp_library.commands.base import EppCommand
from epp_library.responses import PollResult

__all__ = ["Poll"]


@dataclass(frozen=True, slots=True)
class Poll(EppCommand[PollResult]):
    """Polls the message queue (``op="req"``) or acknowledges a message (``op="ack"``).

    An acknowledgement requires ``message_id``; a request must not carry one. Prefer the
    :meth:`request` and :meth:`ack` factories.
    """

    operation: ClassVar[str] = "session:poll"
    mutating: ClassVar[bool] = True

    acknowledge: bool = False
    message_id: str = ""

    def __post_init__(self) -> None:
        message_id = v.optional(self.message_id)
        if self.acknowledge and not message_id:
            raise ValueError("poll acknowledgement requires message ID")
        if not self.acknowledge and message_id:
            raise ValueError("poll request cannot include message ID")
        object.__setattr__(self, "acknowledge", bool(self.acknowledge))
        object.__setattr__(self, "message_id", message_id)

    @classmethod
    def request(cls) -> Poll:
        """``<poll op="req"/>``: reads the oldest queued message without removing it."""
        return cls(False, "")

    @classmethod
    def ack(cls, message_id: str) -> Poll:
        """``<poll op="ack" msgID="..."/>``: removes the message from the queue."""
        return cls(True, message_id)

    @property
    def is_mutating(self) -> bool:
        """Only an acknowledgement changes the queue."""
        return self.acknowledge
