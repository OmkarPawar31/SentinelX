from __future__ import annotations

from sentinelx.collectors.base import ParseContext
from sentinelx.collectors.windows import WindowsParser

CTX = ParseContext(source="windows", hostname="win-host", default_tz="UTC", default_year=2026)


def test_4625_failed_logon() -> None:
    item = {
        "json": {
            "EventID": 4625,
            "Channel": "Security",
            "Computer": "WIN1",
            "TimeCreated": "2026-01-15T10:00:00Z",
            "EventData": {"TargetUserName": "admin", "IpAddress": "203.0.113.5", "LogonType": "3"},
        },
        "raw_json": "{}",
    }
    ev = WindowsParser().parse(item, CTX)
    assert ev is not None
    assert ev.event_type == "authentication_failure"
    assert ev.user == "admin"
    assert ev.source_ip == "203.0.113.5"
    assert ev.logon_type == "3"


def test_4624_success_logon_localhost_ip_normalized() -> None:
    item = {
        "json": {
            "EventID": 4624,
            "Channel": "Security",
            "Computer": "WIN1",
            "TimeCreated": "2026-01-15T10:00:00Z",
            "EventData": {"TargetUserName": "alice", "IpAddress": "127.0.0.1", "LogonType": "2"},
        },
        "raw_json": "{}",
    }
    ev = WindowsParser().parse(item, CTX)
    assert ev is not None
    assert ev.event_type == "authentication_success"
    assert ev.source_ip is None
    assert ev.fields["original_source_ip"] == "127.0.0.1"


def test_4720_account_created() -> None:
    item = {
        "json": {
            "EventID": 4720,
            "Channel": "Security",
            "Computer": "WIN1",
            "TimeCreated": "2026-01-15T10:00:00Z",
            "EventData": {"TargetUserName": "backdoor", "SubjectUserName": "Administrator"},
        },
        "raw_json": "{}",
    }
    ev = WindowsParser().parse(item, CTX)
    assert ev is not None
    assert ev.event_type == "account_created"
    assert ev.target_user == "backdoor"
    assert ev.user == "Administrator"


def test_4732_group_member_added() -> None:
    item = {
        "json": {
            "EventID": 4732,
            "Channel": "Security",
            "Computer": "WIN1",
            "TimeCreated": "2026-01-15T10:00:00Z",
            "EventData": {
                "MemberName": "CN=mallory",
                "SubjectUserName": "admin",
                "TargetUserName": "Administrators",
            },
        },
        "raw_json": "{}",
    }
    ev = WindowsParser().parse(item, CTX)
    assert ev is not None
    assert ev.event_type == "group_member_added"
    assert ev.user == "admin"


def test_sysmon_process_created() -> None:
    item = {
        "json": {
            "EventID": 1,
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Computer": "WIN1",
            "TimeCreated": "2026-01-15T10:00:00Z",
            "EventData": {
                "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "CommandLine": "powershell.exe -enc AAAA",
                "ParentImage": r"C:\Windows\explorer.exe",
                "User": "alice",
            },
        },
        "raw_json": "{}",
    }
    ev = WindowsParser().parse(item, CTX)
    assert ev is not None
    assert ev.event_type == "process_created"
    assert ev.process.image is not None and ev.process.image.endswith("powershell.exe")
    assert ev.process.cmdline == "powershell.exe -enc AAAA"


def test_log_cleared() -> None:
    item = {
        "json": {
            "EventID": 1102,
            "Channel": "Security",
            "Computer": "WIN1",
            "TimeCreated": "2026-01-15T10:00:00Z",
            "EventData": {"SubjectUserName": "Administrator"},
        },
        "raw_json": "{}",
    }
    ev = WindowsParser().parse(item, CTX)
    assert ev is not None
    assert ev.event_type == "log_cleared"
