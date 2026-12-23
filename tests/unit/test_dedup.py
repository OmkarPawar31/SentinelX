from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sentinelx.normalisation.dedup import compute_dedup_hash, event_id_from_hash

TS = datetime(2026, 1, 15, 10, 0, 0, tzinfo=UTC)


def _hash(**overrides: Any) -> str:
    fields: dict[str, Any] = {
        "dataset_id": "ds-1",
        "source": "linux_auth",
        "hostname": "lab",
        "timestamp": TS,
        "event_type": "authentication_failure",
        "user": "alice",
        "source_ip": "10.0.0.5",
        "raw": "Failed password for alice",
    }
    fields.update(overrides)
    return compute_dedup_hash(**fields)


def test_dedup_hash_is_stable() -> None:
    assert _hash() == _hash()


def test_dedup_hash_changes_with_content() -> None:
    assert _hash() != _hash(source_ip="10.0.0.6")
    assert _hash() != _hash(timestamp=datetime(2026, 1, 15, 10, 0, 1, tzinfo=UTC))
    assert _hash() != _hash(raw="different raw line")


def test_dataset_id_scopes_dedup() -> None:
    assert _hash(dataset_id="tuning-seed") != _hash(dataset_id="test-seed")
    assert _hash(dataset_id=None) != _hash(dataset_id="ds-1")


def test_event_id_is_deterministic_uuid5_of_hash() -> None:
    dedup = _hash()
    assert event_id_from_hash(dedup) == event_id_from_hash(dedup)
    assert event_id_from_hash(dedup) != event_id_from_hash(_hash(source_ip="10.0.0.6"))
