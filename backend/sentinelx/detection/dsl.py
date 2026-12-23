from __future__ import annotations

import re
from typing import Any

# Rule fields are dotted paths into the normalised event. A predicate key can
# carry an operator suffix, e.g. "process.cmdline|contains_any".
OPERATORS = {"in", "contains_any", "startswith", "endswith", "regex", "exists"}
_REGEX_MAX_LEN = 200
_REGEX_INPUT_MAX = 4096
# Catches classic catastrophic-backtracking shapes such as (a+)+ or (.*)*.
_NESTED_UNBOUNDED = re.compile(r"\([^)]*[+*][^)]*\)\s*[+*]")


class MatchError(ValueError):
    """Raised when a rule match expression is invalid or unsafe."""


def _get_path(event: dict[str, Any], path: str) -> Any:
    current: Any = event
    for part in path.split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(part)
        if current is None:
            return None
    return current


def _as_text(value: Any) -> str:
    return str(value).lower()


def compile_regex(pattern: str) -> re.Pattern[str]:
    if not isinstance(pattern, str) or not pattern:
        raise MatchError("regex pattern must be a non-empty string")
    if len(pattern) > _REGEX_MAX_LEN:
        raise MatchError(f"regex pattern exceeds {_REGEX_MAX_LEN} characters")
    if _NESTED_UNBOUNDED.search(pattern):
        raise MatchError("regex contains nested unbounded quantifiers")
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error as exc:  # pragma: no cover - depends on pattern
        raise MatchError(f"invalid regex: {exc}") from exc


def _split_key(key: str) -> tuple[str, str]:
    if "|" not in key:
        return key, "eq"
    path, op = key.rsplit("|", 1)
    return path, op


def _validate_predicate(key: str, expected: Any) -> None:
    path, op = _split_key(key)
    if not path:
        raise MatchError("match field path must not be empty")
    if op != "eq" and op not in OPERATORS:
        raise MatchError(f"unknown match operator: {op}")
    if op == "exists":
        if not isinstance(expected, bool):
            raise MatchError("exists expects a boolean")
        return
    if op in {"in", "contains_any"}:
        if not isinstance(expected, list) or not expected:
            raise MatchError(f"{op} expects a non-empty list")
        if not all(isinstance(item, (str, int, float, bool)) for item in expected):
            raise MatchError(f"{op} list values must be scalars")
        return
    if op == "regex":
        compile_regex(expected)
        return
    if isinstance(expected, (dict, list)):
        raise MatchError(f"operator {op} expects a scalar value")


def validate_match(node: Any) -> None:
    """Validate a rule match expression (structure, operators, regex safety)."""
    if not isinstance(node, dict) or not node:
        raise MatchError("match must be a non-empty mapping")
    for key, value in node.items():
        if key in {"all", "any"}:
            if not isinstance(value, list) or not value:
                raise MatchError(f"{key} must be a non-empty list")
            for child in value:
                validate_match(child)
        elif key == "not":
            validate_match(value)
        else:
            _validate_predicate(key, value)


def _match_field(key: str, expected: Any, event: dict[str, Any]) -> bool:
    path, op = _split_key(key)
    actual = _get_path(event, path)
    if op == "exists":
        return bool((actual is not None) == expected)
    if actual is None:
        return False
    if isinstance(actual, list):
        # Treat list fields as their joined text for simple operators.
        actual = [item for item in actual if item is not None]
        text = " ".join(_as_text(item) for item in actual)
    else:
        text = _as_text(actual)
    if op == "eq":
        return text == _as_text(expected)
    if op == "in":
        return text in {_as_text(item) for item in expected}
    if op == "contains_any":
        return any(_as_text(item) in text for item in expected)
    if op == "startswith":
        return text.startswith(_as_text(expected))
    if op == "endswith":
        return text.endswith(_as_text(expected))
    if op == "regex":
        return compile_regex(expected).search(text[:_REGEX_INPUT_MAX]) is not None
    raise MatchError(f"unknown match operator: {op}")  # pragma: no cover


def matches(node: dict[str, Any], event: dict[str, Any]) -> bool:
    """Evaluate a validated match expression against a normalised event dict."""
    if not node:
        return False
    if "all" in node:
        if not all(matches(child, event) for child in node["all"]):
            return False
    if "any" in node:
        if not any(matches(child, event) for child in node["any"]):
            return False
    if "not" in node:
        if matches(node["not"], event):
            return False
    for key, expected in node.items():
        if key in {"all", "any", "not"}:
            continue
        if not _match_field(key, expected, event):
            return False
    return True
