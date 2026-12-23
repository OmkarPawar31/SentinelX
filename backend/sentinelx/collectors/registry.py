from __future__ import annotations

from sentinelx.collectors.base import Parser
from sentinelx.collectors.linux_auth import LinuxAuthParser
from sentinelx.collectors.windows import WindowsParser

_PARSERS: dict[str, Parser] = {
    "linux_auth": LinuxAuthParser(),
    "windows": WindowsParser(),
}


def get_parser(source: str) -> Parser | None:
    return _PARSERS.get(source)
