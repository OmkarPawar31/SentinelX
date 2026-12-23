from __future__ import annotations

import hashlib
import uuid
from datetime import datetime

NAMESPACE = uuid.UUID("a3a2e5f1-4d7c-4d6f-9b2a-4b8a9d5f1c2e")


def compute_dedup_hash(
    *,
    dataset_id: str | None,
    source: str,
    hostname: str,
    timestamp: datetime,
    event_type: str,
    user: str | None,
    source_ip: str | None,
    raw: str | None,
) -> str:
    parts = [
        dataset_id or "",
        source,
        hostname,
        timestamp.isoformat(),
        event_type,
        user or "",
        source_ip or "",
        raw or "",
    ]
    payload = "|".join(parts).encode("utf-8", errors="replace")
    return hashlib.sha256(payload).hexdigest()


def event_id_from_hash(dedup_hash: str) -> str:
    return str(uuid.uuid5(NAMESPACE, dedup_hash))
