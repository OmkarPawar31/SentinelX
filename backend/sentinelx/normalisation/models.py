from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

SourceName = Literal["linux_auth", "windows"]
EventType = Literal[
    "authentication_failure",
    "authentication_success",
    "account_created",
    "group_member_added",
    "process_created",
    "log_cleared",
    "unknown",
]


class ProcessInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")
    image: str | None = None
    cmdline: str | None = None
    parent_image: str | None = None


class ParserInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    version: str


class NormalizedEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str
    timestamp: datetime
    ingested_at: datetime
    source: SourceName
    hostname: str
    event_type: EventType
    outcome: str | None = None
    user: str | None = None
    target_user: str | None = None
    source_ip: str | None = None
    logon_type: str | None = None
    process: ProcessInfo = Field(default_factory=ProcessInfo)
    dedup_hash: str
    raw: str | None = None
    fields: dict[str, Any] = Field(default_factory=dict)
    parser: ParserInfo
    dataset_id: str | None = None


class IngestEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)
    line: str | None = Field(default=None, max_length=8192)
    json_payload: dict[str, Any] | None = Field(default=None, alias="json")


class IngestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_id: str = Field(min_length=1, max_length=128)
    source: SourceName
    hostname: str = Field(min_length=1, max_length=255)
    events: list[IngestEvent] = Field(min_length=1, max_length=1000)
    dataset_id: str | None = Field(default=None, max_length=128)
