"""Contract every launch adapter must implement before it is compatible."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from warden.core import Controller


@dataclass(frozen=True)
class ParsedLine:
    value: str
    record: dict | None = None
    event_type: str = ""


@dataclass(frozen=True)
class Progress:
    current: int
    total: int


class Adapter(ABC):
    name: str

    @abstractmethod
    def build_cmd(self, target: str, options: dict, rate_cap: int) -> list[str]:
        """Return a validated argument vector, without invoking a shell."""

    @abstractmethod
    def parse_line(self, line: str) -> ParsedLine | None:
        """Extract a candidate from one tool output line, or reject the line."""

    @abstractmethod
    def progress(self, line: str) -> Progress | None:
        """Read native progress if available; silence means indeterminate."""

    @abstractmethod
    async def smoke_test(self, controller: Controller, target: str,
                         options: dict, expected_kind: str) -> dict:
        """Run on an explicitly supplied lab target and check expected output."""
