from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from sentinelx.normalisation.models import NormalizedEvent


@dataclass
class ParseContext:
    source: str
    hostname: str
    default_tz: str
    default_year: int
    dataset_id: str | None = None


class Parser(Protocol):
    name: str
    version: str

    def parse(self, item: dict[str, Any], ctx: ParseContext) -> NormalizedEvent | None: ...
