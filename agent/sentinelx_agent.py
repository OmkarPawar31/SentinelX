from __future__ import annotations

import argparse
import json
import logging
import os
import random
import signal
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import httpx
import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

logger = logging.getLogger("sentinelx.agent")
STOP = False


class AgentError(Exception):
    pass


class RetryConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    attempts: int = Field(default=5, ge=1, le=10)
    initial_seconds: float = Field(default=1.0, gt=0)
    max_seconds: float = Field(default=30.0, gt=0)
    multiplier: float = Field(default=2.0, gt=1)
    jitter_seconds: float = Field(default=0.5, ge=0)


class InputConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str = Field(min_length=1)
    source: Literal["linux_auth", "windows"]
    hostname: str = Field(min_length=1, max_length=255)
    dataset_id: str | None = Field(default=None, max_length=128)


class AgentConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    server_url: str = Field(min_length=1)
    agent_id: str = Field(min_length=1, max_length=128)
    agent_key_env: str = Field(min_length=1)
    inputs: list[InputConfig] = Field(min_length=1)
    checkpoint_path: str = Field(min_length=1)
    batch_size: int = Field(default=200, ge=1, le=1000)
    flush_seconds: float = Field(default=2.0, gt=0)
    poll_seconds: float = Field(default=0.5, gt=0)
    request_timeout_seconds: float = Field(default=30.0, gt=0)
    max_line_bytes: int = Field(default=8192, ge=1, le=8192)
    retry: RetryConfig = Field(default_factory=RetryConfig)


@dataclass(frozen=True)
class FileMark:
    device: int
    inode: int
    offset: int


@dataclass(frozen=True)
class PendingEvent:
    event: dict[str, Any]
    path: str
    offset: int


@dataclass
class PendingBatch:
    stream: tuple[str, str, str | None]
    source: str
    hostname: str
    dataset_id: str | None
    events: list[PendingEvent] = field(default_factory=list)
    created_at: float = 0.0


@dataclass(frozen=True)
class FileRead:
    path: str
    mark: FileMark
    events: list[PendingEvent]


class Checkpoint:
    def __init__(self, path: Path) -> None:
        self.path = path

    def load(self) -> dict[str, FileMark]:
        if not self.path.is_file():
            return {}
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            logger.warning(
                "checkpoint could not be read (%s); restarting from offset 0",
                type(exc).__name__,
            )
            return {}
        if not isinstance(payload, dict) or payload.get("version") != 1:
            return {}
        files = payload.get("files")
        if not isinstance(files, dict):
            return {}
        marks: dict[str, FileMark] = {}
        for path, value in files.items():
            if not isinstance(path, str) or not isinstance(value, dict):
                continue
            device = value.get("device")
            inode = value.get("inode")
            offset = value.get("offset")
            if all(isinstance(item, int) and item >= 0 for item in (device, inode, offset)):
                marks[path] = FileMark(device=device, inode=inode, offset=offset)
        return marks

    def save(self, marks: dict[str, FileMark]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "files": {
                path: {"device": mark.device, "inode": mark.inode, "offset": mark.offset}
                for path, mark in sorted(marks.items())
            },
        }
        temporary = self.path.with_name(f"{self.path.name}.tmp")
        temporary.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        os.replace(temporary, self.path)


def load_config(path: Path) -> AgentConfig:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise AgentError(f"could not load config: {type(exc).__name__}") from exc
    try:
        return AgentConfig.model_validate(raw)
    except ValidationError as exc:
        raise AgentError(f"invalid config: {exc.error_count()} field error(s)") from exc


def _read_bounded_line(handle: Any, limit: int) -> tuple[bytes, bool]:
    start = handle.tell()
    chunks: list[bytes] = []
    total = 0
    while total <= limit:
        chunk = handle.readline(limit + 1 - total)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if chunk.endswith(b"\n"):
            return b"".join(chunks), True
        if total > limit:
            break
    if chunks:
        while True:
            chunk = handle.readline(8192)
            if not chunk or chunk.endswith(b"\n"):
                break
    handle.seek(start)
    return b"", False


def read_file(
    path: Path,
    source: Literal["linux_auth", "windows"],
    hostname: str,
    dataset_id: str | None,
    mark: FileMark | None,
    *,
    max_line_bytes: int,
) -> FileRead | None:
    key = str(path)
    try:
        stat = path.stat()
    except OSError:
        logger.warning("input is unavailable: %s", key)
        return None
    current = FileMark(device=int(stat.st_dev), inode=int(stat.st_ino), offset=0)
    rotated = (
        mark is None
        or mark.device != current.device
        or mark.inode != current.inode
        or stat.st_size < mark.offset
    )
    offset = 0 if rotated else mark.offset
    events: list[PendingEvent] = []
    try:
        with path.open("rb") as handle:
            handle.seek(offset)
            while True:
                raw, complete = _read_bounded_line(handle, max_line_bytes)
                if not complete:
                    break
                new_offset = handle.tell()
                line = raw.rstrip(b"\r\n")
                if len(line) > max_line_bytes or not line:
                    if len(line) > max_line_bytes:
                        logger.warning("skipped overlong line: %s", key)
                    offset = new_offset
                    continue
                text = line.decode("utf-8", errors="replace")
                if source == "linux_auth":
                    event: dict[str, Any] = {"line": text}
                else:
                    try:
                        payload = json.loads(text)
                    except ValueError:
                        logger.warning("skipped invalid JSON line: %s", key)
                        offset = new_offset
                        continue
                    if not isinstance(payload, dict):
                        logger.warning("skipped non-object JSON line: %s", key)
                        offset = new_offset
                        continue
                    event = {"json": payload}
                events.append(PendingEvent(event=event, path=key, offset=new_offset))
                offset = new_offset
    except OSError as exc:
        logger.warning("input could not be read (%s): %s", key, type(exc).__name__)
        return None
    return FileRead(path=key, mark=FileMark(current.device, current.inode, offset), events=events)


class Sender:
    def __init__(
        self,
        client: httpx.Client,
        url: str,
        key: str,
        retry: RetryConfig,
        *,
        sleep: Any = time.sleep,
        jitter: Any = random.random,
    ) -> None:
        self._client = client
        self._url = url
        self._key = key
        self._retry = retry
        self._sleep = sleep
        self._jitter = jitter

    def send(self, payload: dict[str, Any]) -> None:
        last_error = "unknown error"
        for attempt in range(1, self._retry.attempts + 1):
            retryable = False
            try:
                response = self._client.post(
                    self._url,
                    json=payload,
                    headers={"X-Agent-Key": self._key},
                )
                if 200 <= response.status_code < 300:
                    return
                last_error = f"HTTP {response.status_code}"
                retryable = response.status_code in (408, 429) or response.status_code >= 500
                if not retryable:
                    raise AgentError(f"ingest rejected with {last_error}")
            except httpx.HTTPError as exc:
                last_error = type(exc).__name__
                retryable = True
            if not retryable or attempt == self._retry.attempts:
                break
            delay = min(
                self._retry.max_seconds,
                self._retry.initial_seconds * (self._retry.multiplier ** (attempt - 1)),
            ) + self._jitter() * self._retry.jitter_seconds
            logger.warning(
                "ingest attempt %s failed (%s); retrying in %.2fs",
                attempt,
                last_error,
                delay,
            )
            self._sleep(delay)
        raise AgentError(f"ingest failed after {self._retry.attempts} attempts ({last_error})")


class TailAgent:
    def __init__(
        self,
        config: AgentConfig,
        key: str,
        client: httpx.Client,
        *,
        checkpoint: Checkpoint | None = None,
        sender: Sender | None = None,
        now: Any = time.monotonic,
    ) -> None:
        self.config = config
        self.checkpoint = checkpoint or Checkpoint(Path(config.checkpoint_path))
        self.marks = self.checkpoint.load()
        self.sender = sender or Sender(client, config.server_url, key, config.retry)
        self._now = now
        self._batches: dict[tuple[str, str, str | None], PendingBatch] = {}
        self._pending_marks: dict[str, FileMark] = {}
        self._paths = {
            str(Path(item.path).expanduser().resolve()): item for item in config.inputs
        }

    @property
    def pending_events(self) -> int:
        return sum(len(batch.events) for batch in self._batches.values())

    def poll_once(self) -> None:
        now = self._now()
        for path_text, item in self._paths.items():
            path = Path(path_text)
            mark = self.marks.get(path_text)
            result = read_file(
                path,
                item.source,
                item.hostname,
                item.dataset_id,
                mark,
                max_line_bytes=self.config.max_line_bytes,
            )
            if result is None:
                continue
            stream = (item.source, item.hostname, item.dataset_id)
            batch = self._batches.setdefault(
                stream,
                PendingBatch(
                    stream=stream,
                    source=item.source,
                    hostname=item.hostname,
                    dataset_id=item.dataset_id,
                    created_at=now,
                ),
            )
            batch.events.extend(result.events)
            if result.events:
                self._pending_marks[path_text] = result.mark
            else:
                self.marks[path_text] = result.mark
                self._pending_marks.pop(path_text, None)
                self.checkpoint.save(self.marks)
            if len(batch.events) >= self.config.batch_size:
                self.flush(stream)
        for stream in list(self._batches):
            batch = self._batches[stream]
            if self._now() - batch.created_at >= self.config.flush_seconds:
                self.flush(stream)

    def flush(self, stream: tuple[str, str, str | None]) -> None:
        batch = self._batches.get(stream)
        if batch is None or not batch.events:
            return
        events = batch.events[: self.config.batch_size]
        remaining = batch.events[self.config.batch_size :]
        payload: dict[str, Any] = {
            "agent_id": self.config.agent_id,
            "source": batch.source,
            "hostname": batch.hostname,
            "events": [item.event for item in events],
        }
        if batch.dataset_id is not None:
            payload["dataset_id"] = batch.dataset_id
        self.sender.send(payload)
        for item in events:
            mark = self.marks.get(item.path)
            pending = self._pending_marks.get(item.path)
            rotated = mark is not None and pending is not None and (
                mark.device != pending.device or mark.inode != pending.inode
            )
            if mark is None or rotated or item.offset > mark.offset:
                device = pending.device if pending else (mark.device if mark else 0)
                inode = pending.inode if pending else (mark.inode if mark else 0)
                self.marks[item.path] = FileMark(device, inode, item.offset)
        self.checkpoint.save(self.marks)
        logger.info("sent %s event(s) from %s", len(events), batch.hostname)
        if remaining:
            self._batches[stream] = PendingBatch(
                stream=stream,
                source=batch.source,
                hostname=batch.hostname,
                dataset_id=batch.dataset_id,
                events=remaining,
                created_at=self._now(),
            )
            return
        del self._batches[stream]

    def flush_all(self) -> None:
        for stream in list(self._batches):
            self.flush(stream)


def _handle_signal(signum: int, frame: Any) -> None:
    global STOP
    STOP = True


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Tail local log files into SentinelX")
    parser.add_argument("--config", required=True, help="Path to YAML config")
    parser.add_argument("--once", action="store_true", help="Read current data and flush once")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    try:
        config = load_config(Path(args.config).expanduser().resolve())
        key = os.environ.get(config.agent_key_env)
        if not key:
            raise AgentError(f"{config.agent_key_env} is not set")
        signal.signal(signal.SIGINT, _handle_signal)
        signal.signal(signal.SIGTERM, _handle_signal)
        with httpx.Client(timeout=config.request_timeout_seconds) as client:
            agent = TailAgent(config, key, client)
            if args.once:
                agent.poll_once()
                agent.flush_all()
                return 0
            while not STOP:
                agent.poll_once()
                if STOP:
                    break
                time.sleep(config.poll_seconds)
            agent.flush_all()
        return 0
    except AgentError as exc:
        logger.error("agent stopped: %s", exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
