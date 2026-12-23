from __future__ import annotations

import json
from pathlib import Path

from datasets.generator.generate import generate
from sentinelx.collectors.base import ParseContext
from sentinelx.collectors.linux_auth import LinuxAuthParser
from sentinelx.collectors.windows import WindowsParser


def test_same_seed_produces_identical_files(tmp_path: Path) -> None:
    a = generate(1337, tmp_path / "a")
    b = generate(1337, tmp_path / "b")
    assert a["files"] == b["files"]
    for name in a["files"].values():
        assert (tmp_path / "a" / name).read_bytes() == (tmp_path / "b" / name).read_bytes()


def test_manifest_counts_match_files(tmp_path: Path) -> None:
    manifest = generate(1337, tmp_path)
    linux_lines = [
        line
        for line in (tmp_path / manifest["files"]["linux"]).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    windows_lines = [
        line
        for line in (tmp_path / manifest["files"]["windows"]).read_text(
            encoding="utf-8"
        ).splitlines()
        if line.strip()
    ]
    labels = json.loads((tmp_path / manifest["files"]["labels"]).read_text(encoding="utf-8"))
    assert manifest["linux_events"] == len(linux_lines)
    assert manifest["windows_events"] == len(windows_lines)
    assert manifest["labels"] == len(labels)
    assert manifest["dataset_id"] == "synthetic-seed-1337"


def test_different_seeds_are_scenario_scoped(tmp_path: Path) -> None:
    a = generate(1337, tmp_path / "a")
    b = generate(4242, tmp_path / "b")
    labels_a = json.loads((tmp_path / "a" / a["files"]["labels"]).read_text(encoding="utf-8"))
    labels_b = json.loads((tmp_path / "b" / b["files"]["labels"]).read_text(encoding="utf-8"))
    assert labels_a[0]["scenario_id"] != labels_b[0]["scenario_id"]
    assert a["dataset_id"] != b["dataset_id"]


def test_generated_events_parse_with_parsers(tmp_path: Path) -> None:
    manifest = generate(1337, tmp_path)
    dataset_id = manifest["dataset_id"]

    linux_lines = [
        line
        for line in (tmp_path / manifest["files"]["linux"]).read_text(
            encoding="utf-8"
        ).splitlines()
        if line.strip()
    ]
    linux_ctx = ParseContext(
        source="linux_auth",
        hostname="linux-host-01",
        default_tz="UTC",
        default_year=2026,
        dataset_id=dataset_id,
    )
    linux_parsed = [LinuxAuthParser().parse({"line": line}, linux_ctx) for line in linux_lines]
    assert all(event is not None for event in linux_parsed)

    windows_events = [
        json.loads(line)
        for line in (tmp_path / manifest["files"]["windows"]).read_text(
            encoding="utf-8"
        ).splitlines()
        if line.strip()
    ]
    windows_ctx = ParseContext(
        source="windows",
        hostname="win-host-01",
        default_tz="UTC",
        default_year=2026,
        dataset_id=dataset_id,
    )
    windows_parsed = [
        WindowsParser().parse({"json": event, "raw_json": json.dumps(event)}, windows_ctx)
        for event in windows_events
    ]
    assert all(event is not None for event in windows_parsed)

