from __future__ import annotations

from scripts.download_feeds import parse_feodo, parse_urlhaus

FEODO = """# Feodo Tracker IP Blocklist
first_seen_utc,dst_ip,dst_port,c2_status,last_online,malware
2026-01-01 00:00:00,203.0.113.10,443,online,2026-01-02,emotet
2026-01-01 00:00:00,not-an-ip,80,online,2026-01-02,emotet
2026-01-01 00:00:00,8.8.4.4,443,online,2026-01-02,emotet
"""

URLHAUS = """# URLhaus recent URLs
id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
1,2026-01-01,http://203.0.113.20/payload.bin,online,2026-01-02,malware,,,
2,2026-01-01,http://example.com/path,online,2026-01-02,malware,,,
3,2026-01-01,https://8.8.4.4:8443/x,online,2026-01-02,malware,,,
"""


def test_parse_feodo_extracts_valid_dst_ips() -> None:
    assert parse_feodo(FEODO) == ["8.8.4.4", "203.0.113.10"]


def test_parse_urlhaus_extracts_ip_hosts_only() -> None:
    assert parse_urlhaus(URLHAUS) == ["8.8.4.4", "203.0.113.20"]
