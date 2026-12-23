from __future__ import annotations

from typing import Any

import pytest

from sentinelx.enrichment.enricher import Enricher, is_public_ip
from sentinelx.enrichment.feeds import FeedProvider, has_feed_match
from sentinelx.enrichment.geoip import GeoIPProvider

PUBLIC_IP = "8.8.8.8"


class FeedStub:
    def __init__(self, matches: list[dict[str, str]] | None = None, error: bool = False) -> None:
        self.matches = matches or []
        self.error = error

    async def lookup_ip(self, value: str) -> list[dict[str, str]]:
        if self.error:
            raise RuntimeError("feed unavailable")
        return list(self.matches)


class Country:
    def __init__(self, iso_code: str | None) -> None:
        self.iso_code = iso_code


class CityResponse:
    def __init__(self, iso_code: str | None) -> None:
        self.country = Country(iso_code)


class AsnResponse:
    def __init__(self, number: int | None, organization: str | None) -> None:
        self.autonomous_system_number = number
        self.autonomous_system_organization = organization


class CityReader:
    def __init__(self, iso_code: str | None) -> None:
        self.iso_code = iso_code

    def city(self, ip: str) -> CityResponse:
        return CityResponse(self.iso_code)


class AsnReader:
    def __init__(self, number: int | None, organization: str | None) -> None:
        self.number = number
        self.organization = organization

    def asn(self, ip: str) -> AsnResponse:
        return AsnResponse(self.number, self.organization)


def _alert(source_ip: Any = PUBLIC_IP) -> dict[str, Any]:
    return {
        "alert_id": "alert-1",
        "entities": {"user": "alice", "source_ip": source_ip, "hostname": "web-01"},
    }


def test_public_ip_detection() -> None:
    assert is_public_ip(PUBLIC_IP)
    assert not is_public_ip("10.0.0.1")
    assert not is_public_ip("127.0.0.1")
    assert not is_public_ip("203.0.113.50")
    assert not is_public_ip(None)


@pytest.mark.asyncio
async def test_private_ip_is_skipped_without_lookups() -> None:
    geoip = GeoIPProvider(readers=(None, None))
    enricher = Enricher(geoip, FeedProvider(FeedStub([{"source": "x", "type": "ip"}])))
    assert await enricher.enrich(_alert("10.0.0.1")) == {}


@pytest.mark.asyncio
async def test_missing_geoip_and_feed_are_unavailable_not_errors() -> None:
    enricher = Enricher(GeoIPProvider("", ""), FeedProvider(FeedStub()))
    result = await enricher.enrich(_alert())
    entry = result[PUBLIC_IP]
    assert entry["status"] == {"geoip": "unavailable", "feeds": "no_data"}
    assert entry["geo"] == {"country": None, "asn": None, "org": None}
    assert entry["feeds"] == []


@pytest.mark.asyncio
async def test_geoip_success_and_feed_match() -> None:
    geoip = GeoIPProvider(
        readers=(CityReader("US"), AsnReader(15169, "Google LLC"))
    )
    feeds = FeedProvider(
        FeedStub([{"source": "feodo_tracker", "type": "ip", "extra": "ignored"}])
    )
    result = await Enricher(geoip, feeds).enrich(_alert())
    entry = result[PUBLIC_IP]
    assert entry["geo"] == {"country": "US", "asn": 15169, "org": "Google LLC"}
    assert entry["feeds"] == [{"source": "feodo_tracker", "type": "ip"}]
    assert entry["status"] == {"geoip": "ok", "feeds": "ok"}
    assert has_feed_match(result)


@pytest.mark.asyncio
async def test_geoip_no_data_status() -> None:
    geoip = GeoIPProvider(readers=(CityReader(None), AsnReader(None, None)))
    result = await Enricher(geoip, FeedProvider(FeedStub())).enrich(_alert())
    entry = result[PUBLIC_IP]
    assert entry["status"]["geoip"] == "no_data"
    assert not has_feed_match(result)


@pytest.mark.asyncio
async def test_feed_failure_is_unavailable() -> None:
    feeds = FeedProvider(FeedStub(error=True))
    result = await Enricher(GeoIPProvider(readers=(None, None)), feeds).enrich(_alert())
    assert result[PUBLIC_IP]["status"]["feeds"] == "unavailable"
