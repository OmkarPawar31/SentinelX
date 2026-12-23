from __future__ import annotations

from pathlib import Path
from typing import Any

from geoip2.errors import AddressNotFoundError

_EMPTY_GEO: dict[str, Any] = {"country": None, "asn": None, "org": None}


def _open_reader(path: str) -> Any | None:
    if not path or not Path(path).is_file():
        return None
    try:
        from geoip2.database import Reader

        return Reader(path)
    except Exception:
        return None


class GeoIPProvider:
    def __init__(
        self,
        city_db: str = "",
        asn_db: str = "",
        *,
        readers: tuple[Any | None, Any | None] | None = None,
    ) -> None:
        self._city_db = city_db
        self._asn_db = asn_db
        self._readers = readers
        self._loaded = readers is not None
        self._city_reader: Any | None = None
        self._asn_reader: Any | None = None

    def _get_readers(self) -> tuple[Any | None, Any | None]:
        if not self._loaded:
            self._city_reader = _open_reader(self._city_db)
            self._asn_reader = _open_reader(self._asn_db)
            self._loaded = True
        elif self._readers is not None:
            return self._readers
        return self._city_reader, self._asn_reader

    def lookup(self, ip: str) -> tuple[dict[str, Any], str]:
        city_reader, asn_reader = self._get_readers()
        if city_reader is None and asn_reader is None:
            return dict(_EMPTY_GEO), "unavailable"

        geo = dict(_EMPTY_GEO)
        successes = 0
        errors = 0
        found = False

        if city_reader is not None:
            try:
                response = city_reader.city(ip)
                successes += 1
                country = getattr(getattr(response, "country", None), "iso_code", None)
                if country:
                    geo["country"] = country
                    found = True
            except AddressNotFoundError:
                successes += 1
            except Exception:
                errors += 1

        if asn_reader is not None:
            try:
                response = asn_reader.asn(ip)
                successes += 1
                number = getattr(response, "autonomous_system_number", None)
                organization = getattr(
                    response, "autonomous_system_organization", None
                )
                if number is not None:
                    geo["asn"] = number
                    found = True
                if organization:
                    geo["org"] = organization
                    found = True
            except AddressNotFoundError:
                successes += 1
            except Exception:
                errors += 1

        if found:
            return geo, "ok"
        if successes:
            return geo, "no_data"
        if errors:
            return geo, "unavailable"
        return geo, "unavailable"
