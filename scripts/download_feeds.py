from __future__ import annotations

import argparse
import asyncio
import csv
import io
import ipaddress
import sys
import urllib.request
from datetime import UTC, datetime
from urllib.parse import urlsplit

from sentinelx.config import get_settings
from sentinelx.db.client import close_client, get_db

FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.csv"
URLHAUS_URL = "https://urlhaus.abuse.ch/downloads/csv_recent/"
FEODO_SOURCE = "feodo_tracker"
URLHAUS_SOURCE = "urlhaus"


def _clean_rows(text: str) -> list[list[str]]:
    lines = [line for line in text.splitlines() if line.strip() and not line.startswith("#")]
    return list(csv.reader(io.StringIO("\n".join(lines))))


def _header_index(rows: list[list[str]], name: str) -> int | None:
    if not rows:
        return None
    for index, value in enumerate(rows[0]):
        if value.strip().lower() == name:
            return index
    return None


def _valid_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def _ip_sort_key(value: str) -> tuple[int, bytes]:
    address = ipaddress.ip_address(value)
    return address.version, address.packed


def parse_feodo(text: str) -> list[str]:
    rows = _clean_rows(text)
    column = _header_index(rows, "dst_ip")
    start = 0
    if column is not None:
        start = 1
    else:
        column = 1
    found: set[str] = set()
    for row in rows[start:]:
        if len(row) <= column:
            continue
        ip = _valid_ip(row[column])
        if ip:
            found.add(ip)
    return sorted(found, key=_ip_sort_key)


def parse_urlhaus(text: str) -> list[str]:
    rows = _clean_rows(text)
    column = _header_index(rows, "url")
    start = 0
    if column is not None:
        start = 1
    else:
        column = 2
    found: set[str] = set()
    for row in rows[start:]:
        if len(row) <= column:
            continue
        host = urlsplit(row[column].strip()).hostname
        if not host:
            continue
        ip = _valid_ip(host)
        if ip:
            found.add(ip)
    return sorted(found, key=_ip_sort_key)


def fetch(url: str, timeout: int = 60) -> str:
    headers = {"User-Agent": "sentinelx-light/0.1"}
    request = urllib.request.Request(url, headers=headers)  # noqa: S310
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
        return response.read().decode("utf-8", errors="replace")


async def replace_source(source: str, ips: list[str]) -> int:
    settings = get_settings()
    db = get_db(settings)
    await db.feed_indicators.delete_many({"source": source})
    if not ips:
        return 0
    now = datetime.now(UTC)
    docs = [
        {
            "source": source,
            "type": "ip",
            "value": ip,
            "updated_at": now,
        }
        for ip in ips
    ]
    await db.feed_indicators.insert_many(docs, ordered=False)
    return len(docs)


async def _run(args: argparse.Namespace) -> int:
    jobs: list[tuple[str, str, str]] = []
    if args.source in {"all", "feodo"}:
        jobs.append((FEODO_SOURCE, FEODO_URL, "feodo"))
    if args.source in {"all", "urlhaus"}:
        jobs.append((URLHAUS_SOURCE, URLHAUS_URL, "urlhaus"))

    downloaded: list[tuple[str, list[str]]] = []
    failed = False
    for source, url, parser_name in jobs:
        try:
            text = fetch(url, timeout=args.timeout)
            ips = parse_feodo(text) if parser_name == "feodo" else parse_urlhaus(text)
        except Exception as exc:
            print(f"{source}: download failed: {exc}", file=sys.stderr)
            failed = True
            continue
        if not ips:
            print(f"{source}: feed contained no IP indicators", file=sys.stderr)
            failed = True
            continue
        downloaded.append((source, ips))

    for source, ips in downloaded:
        count = await replace_source(source, ips)
        print(f"{source}: stored {count} indicators")

    await close_client()
    return 1 if failed else 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Refresh local threat feeds for SentinelX")
    parser.add_argument("--source", choices=["all", "feodo", "urlhaus"], default="all")
    parser.add_argument("--timeout", type=int, default=60)
    args = parser.parse_args()
    raise SystemExit(asyncio.run(_run(args)))


if __name__ == "__main__":
    main()
