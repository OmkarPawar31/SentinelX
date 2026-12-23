from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, cast

from bson import ObjectId


def serialize(value: Any) -> Any:
    if isinstance(value, datetime):
        moment = value if value.tzinfo else value.replace(tzinfo=UTC)
        return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")
    if isinstance(value, ObjectId):
        return str(value)
    if isinstance(value, dict):
        return {key: serialize(item) for key, item in value.items()}
    if isinstance(value, list):
        return [serialize(item) for item in value]
    return value


def public_doc(doc: dict[str, Any]) -> dict[str, Any]:
    result = serialize(dict(doc))
    result.pop("_id", None)
    return cast(dict[str, Any], result)
