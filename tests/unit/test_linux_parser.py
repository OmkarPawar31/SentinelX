from __future__ import annotations

from sentinelx.collectors.base import ParseContext
from sentinelx.collectors.linux_auth import LinuxAuthParser

CTX = ParseContext(source="linux_auth", hostname="lab", default_tz="UTC", default_year=2025)


def test_failed_password_invalid_user() -> None:
    line = (
        "Dec 10 06:55:06 LabSZ sshd[24200]: Failed password for invalid user webmaster "
        "from 173.234.31.186 port 38926 ssh2"
    )
    ev = LinuxAuthParser().parse({"line": line}, CTX)
    assert ev is not None
    assert ev.event_type == "authentication_failure"
    assert ev.user == "webmaster"
    assert ev.source_ip == "173.234.31.186"
    assert ev.fields["invalid_user"] is True


def test_invalid_user_line() -> None:
    line = "Dec 10 07:02:47 LabSZ sshd[24203]: Invalid user test9 from 52.80.34.196"
    ev = LinuxAuthParser().parse({"line": line}, CTX)
    assert ev is not None
    assert ev.event_type == "authentication_failure"
    assert ev.user == "test9"
    assert ev.source_ip == "52.80.34.196"
    assert ev.fields["invalid_user"] is True


def test_accepted_password() -> None:
    line = (
        "Dec 10 07:07:38 LabSZ sshd[24206]: Accepted password for fztu "
        "from 113.118.187.34 port 31938 ssh2"
    )
    ev = LinuxAuthParser().parse({"line": line}, CTX)
    assert ev is not None
    assert ev.event_type == "authentication_success"
    assert ev.user == "fztu"
    assert ev.source_ip == "113.118.187.34"
    assert ev.outcome == "success"


def test_useradd() -> None:
    line = "Dec 10 07:08:00 LabSZ useradd[3000]: new user: name=mallory, UID=1001, GID=1001"
    ev = LinuxAuthParser().parse({"line": line}, CTX)
    assert ev is not None
    assert ev.event_type == "account_created"
    assert ev.target_user == "mallory"


def test_usermod_group() -> None:
    line = "Dec 10 07:09:00 LabSZ usermod[3001]: add 'mallory' to group 'sudo'"
    ev = LinuxAuthParser().parse({"line": line}, CTX)
    assert ev is not None
    assert ev.event_type == "group_member_added"
    assert ev.target_user == "mallory"
    assert ev.fields.get("group") == "sudo"


def test_unrecognized_returns_none() -> None:
    line = "Dec 10 07:09:00 LabSZ sshd[3001]: Connection closed by 1.2.3.4"
    assert LinuxAuthParser().parse({"line": line}, CTX) is None


def test_fixture_loghub_sample_lines_parse() -> None:
    # Representative Loghub OpenSSH-style lines (fixture).
    from pathlib import Path

    fixture = Path(__file__).resolve().parents[1] / "fixtures" / "linux" / "auth.log"
    lines = [line for line in fixture.read_text(encoding="utf-8").splitlines() if line.strip()]
    parser = LinuxAuthParser()
    parsed = [parser.parse({"line": line}, CTX) for line in lines]
    assert len(lines) == 5
    assert sum(1 for p in parsed if p is not None) == 5
