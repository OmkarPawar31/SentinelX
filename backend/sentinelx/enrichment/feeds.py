from __future__ import annotations

from typing import Any, Protocol


class FeedLookup(Protocol):
    async def lookup_ip(self, value: str) -> list[dict[str, str]]: ...


class FeedProvider:
    def __init__(self, lookup: FeedLookup) -> None:
        self._lookup = lookup

    async def lookup(self, ip: str) -> tuple[list[dict[str, str]], str]:
        try:
            matches = await self._lookup.lookup_ip(ip)
        except Exception:
            return [], "unavailable"
        if not matches:
            return [], "no_data"
        cleaned: list[dict[str, str]] = []
        for match in matches:
            source = match.get("source")
            indicator_type = match.get("type")
            if isinstance(source, str) and isinstance(indicator_type, str):
                cleaned.append({"source": source, "type": indicator_type})
        ordered = sorted(cleaned, key=lambda item: (item["source"], item["type"]))
        if not ordered:
            return [], "no_data"
        return ordered, "ok"


def has_feed_match(enrichment: dict[str, Any]) -> bool:
    for value in enrichment.values():
        if isinstance(value, dict) and value.get("feeds"):
            return True
    return False
