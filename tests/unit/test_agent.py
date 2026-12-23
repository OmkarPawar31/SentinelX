from __future__ import annotations

import json
import logging
import sys
from dataclasses import dataclass
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from agent.sentinelx_agent import AgentConfig, Checkpoint, Sender, TailAgent, load_config, read_file


@dataclass
class FakeResponse:
    status_code: int


class FakeClient:
    def __init__(self, responses: list[FakeResponse]) -> None:
        self.responses = responses
        self.calls: list[dict[str, object]] = []

    def post(self, url: str, *, json: object, headers: dict[str, str]) -> FakeResponse:
        self.calls.append({"url": url, "json": json, "headers": headers})
        return self.responses.pop(0)


class FakeSender:
    def __init__(self) -> None:
        self.payloads: list[dict[str, object]] = []

    def send(self, payload: dict[str, object]) -> None:
        self.payloads.append(payload)


def write_lines(path: Path, lines: list[str]) -> None:
    path.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")


def test_load_config_example() -> None:
    config_path = Path(__file__).resolve().parents[2] / "agent" / "config.example.yaml"
    config = load_config(config_path)
    assert config.batch_size == 200
    assert config.flush_seconds == 2
    assert config.inputs[0].source == "linux_auth"
    assert config.agent_key_env == "SENTINELX_AGENT_KEY"


def test_read_file_checkpoints_offset_and_skips_partial_lines(tmp_path: Path) -> None:
    path = tmp_path / "auth.log"
    write_lines(path, ["first", "second"])
    first = read_file(path, "linux_auth", "host", None, None, max_line_bytes=8192)
    assert first is not None
    assert len(first.events) == 2
    assert first.events[1].offset == path.stat().st_size

    with path.open("a", encoding="utf-8") as handle:
        handle.write("third")
    second = read_file(path, "linux_auth", "host", None, first.mark, max_line_bytes=8192)
    assert second is not None
    assert second.events == []
    assert second.mark.offset == first.mark.offset

    with path.open("a", encoding="utf-8") as handle:
        handle.write("\n")
    third = read_file(path, "linux_auth", "host", None, second.mark, max_line_bytes=8192)
    assert third is not None
    assert [item.event["line"] for item in third.events] == ["third"]


def test_read_file_detects_truncation_and_parses_windows_json(tmp_path: Path) -> None:
    path = tmp_path / "windows.jsonl"
    write_lines(path, ["a much longer old line that should be truncated"])
    first = read_file(path, "windows", "host", "dataset", None, max_line_bytes=8192)
    assert first is not None

    write_lines(path, ['{"event_id": 1}'])
    second = read_file(path, "windows", "host", "dataset", first.mark, max_line_bytes=8192)
    assert second is not None
    assert len(second.events) == 1
    assert second.events[0].event == {"json": {"event_id": 1}}


def test_sender_retries_with_backoff_and_never_logs_key(caplog: pytest.LogCaptureFixture) -> None:
    key = "super-secret-agent-key"
    client = FakeClient([FakeResponse(429), FakeResponse(200)])
    sleeps: list[float] = []
    sender = Sender(
        client,
        "http://example.invalid/ingest",
        key,
        AgentConfig(
            server_url="http://example.invalid/ingest",
            agent_id="agent",
            agent_key_env="KEY",
            inputs=[{"path": "a.log", "source": "linux_auth", "hostname": "host"}],
            checkpoint_path="checkpoint.json",
        ).retry,
        sleep=sleeps.append,
        jitter=lambda: 0.5,
    )
    with caplog.at_level(logging.INFO):
        sender.send({"agent_id": "agent", "events": []})
    assert len(sleeps) == 1
    assert sleeps[0] == pytest.approx(1.25)
    assert client.calls[0]["headers"] == {"X-Agent-Key": key}
    assert key not in caplog.text


def test_tail_agent_batches_sends_and_checkpoints(tmp_path: Path) -> None:
    path = (tmp_path / "auth.log").resolve()
    write_lines(path, ["one", "two", "three"])
    checkpoint_path = tmp_path / "checkpoint.json"
    config = AgentConfig(
        server_url="http://example.invalid/ingest",
        agent_id="agent-1",
        agent_key_env="KEY",
        inputs=[
            {
                "path": str(path),
                "source": "linux_auth",
                "hostname": "host",
                "dataset_id": "linux",
            }
        ],
        checkpoint_path=str(checkpoint_path),
        batch_size=2,
        flush_seconds=100,
    )
    sender = FakeSender()
    agent = TailAgent(
        config,
        "key",
        httpx.Client(),
        checkpoint=Checkpoint(checkpoint_path),
        sender=sender,
    )
    agent.poll_once()

    assert len(sender.payloads) == 1
    assert sender.payloads[0]["agent_id"] == "agent-1"
    assert sender.payloads[0]["dataset_id"] == "linux"
    assert [event["line"] for event in sender.payloads[0]["events"]] == ["one", "two"]
    assert agent.pending_events == 1
    checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    assert checkpoint["files"][str(path)]["offset"] == path.read_bytes().index(b"three")
