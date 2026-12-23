from __future__ import annotations

import ipaddress
from typing import Any

from sentinelx.enrichment.feeds import FeedProvider
from sentinelx.enrichment.geoip import GeoIPProvider


def is_public_ip(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    try:
        return ipaddress.ip_address(value.strip()).is_global
    except ValueError:
        return False


class Enricher:
    def __init__(self, geoip: GeoIPProvider, feeds: FeedProvider) -> None:
        self._geoip = geoip
        self._feeds = feeds

    async def enrich(self, alert: dict[str, Any]) -> dict[str, Any]:
        entities = alert.get("entities")
        if not isinstance(entities, dict):
            return {}
        source_ip = entities.get("source_ip")
        if not is_public_ip(source_ip):
            return {}
        ip = str(source_ip).strip()
        geo, geo_status = self._geoip.lookup(ip)
        feeds, feed_status = await self._feeds.lookup(ip)
        return {
            ip: {
                "geo": geo,
                "feeds": feeds,
                "status": {"geoip": geo_status, "feeds": feed_status},
            }
        }
