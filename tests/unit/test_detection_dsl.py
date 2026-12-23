from __future__ import annotations

import pytest

from sentinelx.detection.dsl import MatchError, compile_regex, matches, validate_match

EVENT = {
    "event_type": "authentication_failure",
    "user": "Alice",
    "source_ip": "10.0.0.5",
    "process": {"image": "C:\\Windows\\System32\\cmd.exe", "cmdline": "cmd /c whoami"},
    "hostname": "web-01",
    "tags": ["auth", "linux"],
}


def test_equality_is_case_insensitive() -> None:
    validate_match({"user": "alice"})
    assert matches({"user": "alice"}, EVENT)


def test_operators_and_dotted_paths() -> None:
    assert matches({"user|in": ["bob", "ALICE"]}, EVENT)
    assert matches({"process.image|endswith": "cmd.exe"}, EVENT)
    assert matches({"process.image|startswith": "c:\\windows"}, EVENT)
    assert matches({"process.cmdline|contains_any": ["whoami", "id"]}, EVENT)
    assert matches({"process.image|regex": r"cmd\.exe$"}, EVENT)
    assert matches({"user|exists": True}, EVENT)
    assert matches({"target_user|exists": False}, EVENT)


def test_boolean_composition_and_list_fields() -> None:
    assert matches({"all": [{"user": "alice"}, {"not": {"hostname": "db-01"}}]}, EVENT)
    assert matches({"any": [{"hostname": "db-01"}, {"hostname": "web-01"}]}, EVENT)
    assert matches({"tags|contains_any": ["auth"]}, EVENT)


def test_validation_rejects_unsafe_or_unknown_expressions() -> None:
    with pytest.raises(MatchError):
        validate_match({})
    with pytest.raises(MatchError):
        validate_match({"user|unknown": "x"})
    with pytest.raises(MatchError):
        validate_match({"user|in": "alice"})
    with pytest.raises(MatchError):
        validate_match({"user|exists": "yes"})


def test_regex_safety_limits() -> None:
    with pytest.raises(MatchError):
        compile_regex("(a+)+$")
    with pytest.raises(MatchError):
        compile_regex("a" * 201)
    assert compile_regex("cmd\\.exe$").search("cmd.exe")
