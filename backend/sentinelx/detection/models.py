from __future__ import annotations

import re
from typing import Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from sentinelx.detection.dsl import validate_match

RuleType = Literal["stateless", "threshold", "distinct_count", "sequence"]
Severity = Literal["low", "medium", "high", "critical"]
Confidence = Literal["low", "medium", "high"]

_DURATION_RE = re.compile(r"^(\d{1,6})([smh])$")
_MAX_DURATION_SECONDS = 24 * 3600
_UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600}


def parse_duration(value: str) -> int:
    if not isinstance(value, str):
        raise ValueError("duration must be a string like 30s, 5m or 1h")
    match = _DURATION_RE.fullmatch(value)
    if not match:
        raise ValueError(f"invalid duration: {value!r} (use s, m or h)")
    seconds = int(match.group(1)) * _UNIT_SECONDS[match.group(2)]
    if seconds <= 0 or seconds > _MAX_DURATION_SECONDS:
        raise ValueError(f"duration must be between 1s and 24h: {value!r}")
    return seconds


class AttackRef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    technique: str = Field(min_length=1, max_length=64)
    tactic: str = Field(min_length=1, max_length=64)
    rationale: str = Field(min_length=1, max_length=512)


class SequenceStep(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=64)
    match: dict[str, Any]
    count: int = Field(default=1, ge=1, le=1000)


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^SX-\d{3}$")
    version: int = Field(ge=1)
    enabled: bool = True
    title: str = Field(min_length=1, max_length=200)
    type: RuleType
    severity: Severity
    confidence: Confidence = "medium"

    match: dict[str, Any] | None = None
    group_by: list[str] | None = None
    window: str | None = None
    threshold: int | None = Field(default=None, ge=1)
    suppress: str | None = None
    distinct_field: str | None = None
    distinct_threshold: int | None = Field(default=None, ge=1)
    steps: list[SequenceStep] | None = None
    by: list[str] | None = None
    within: str | None = None

    attack: list[AttackRef] = Field(default_factory=list)
    false_positive_notes: str | None = Field(default=None, max_length=2000)

    @model_validator(mode="after")
    def _validate_by_type(self) -> Self:
        if self.type == "stateless":
            self._require_match()
            self._reject_fields("group_by", "window", "threshold", "distinct_field")
            self._reject_fields("distinct_threshold", "steps", "by", "within")
        elif self.type == "threshold":
            self._require_match()
            self._require(self.group_by, "group_by")
            self._require(self.window, "window")
            self._require(self.threshold, "threshold")
            parse_duration(self.window or "")
            if self.suppress:
                parse_duration(self.suppress)
        elif self.type == "distinct_count":
            self._require_match()
            self._require(self.group_by, "group_by")
            self._require(self.window, "window")
            self._require(self.distinct_field, "distinct_field")
            self._require(self.distinct_threshold, "distinct_threshold")
            parse_duration(self.window or "")
            if self.suppress:
                parse_duration(self.suppress)
        elif self.type == "sequence":
            if not self.steps or len(self.steps) != 2:
                raise ValueError("sequence rules require exactly two steps")
            self._require(self.by, "by")
            self._require(self.within, "within")
            parse_duration(self.within or "")
            for step in self.steps:
                validate_match(step.match)
            if self.steps[0].count < 1:
                raise ValueError("sequence step 1 count must be at least 1")
            if self.steps[1].count != 1:
                raise ValueError("sequence step 2 must match exactly one event")
            self._reject_fields("match", "group_by", "window", "threshold")
            self._reject_fields("distinct_field", "distinct_threshold")
        return self

    def _require_match(self) -> None:
        self._require(self.match, "match")
        validate_match(self.match)

    def _require(self, value: Any, name: str) -> None:
        if value is None or (isinstance(value, list) and not value):
            raise ValueError(f"{self.type} rules require {name}")

    def _reject_fields(self, *names: str) -> None:
        for name in names:
            if getattr(self, name) is not None:
                raise ValueError(f"{name} is not valid for {self.type} rules")

    def window_seconds(self) -> int | None:
        return parse_duration(self.window) if self.window else None

    def suppress_seconds(self) -> int:
        if self.suppress:
            return parse_duration(self.suppress)
        return self.window_seconds() or 0

    def within_seconds(self) -> int | None:
        return parse_duration(self.within) if self.within else None

    def longest_seconds(self) -> int:
        return max(self.window_seconds() or 0, self.within_seconds() or 0)
