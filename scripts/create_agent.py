from __future__ import annotations

import argparse
import asyncio
import hashlib
import secrets
import sys
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sentinelx.config import get_settings
from sentinelx.db.client import close_client, get_db


def _hash_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--agent-id", required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--inactive", action="store_true")
    args = parser.parse_args()

    raw_key = secrets.token_urlsafe(32)  # 256-bit
    settings = get_settings()
    db = get_db(settings)
    doc = {
        "agent_id": args.agent_id,
        "name": args.name,
        "key_hash": _hash_key(raw_key),
        "active": not args.inactive,
        "last_used_at": None,
        "created_at": datetime.now(UTC),
    }
    existing = await db.agents.find_one({"agent_id": args.agent_id})
    if existing:
        await db.agents.update_one({"_id": existing["_id"]}, {"$set": doc})
        print(f"updated agent: {args.agent_id}")
    else:
        await db.agents.insert_one(doc)
        print(f"created agent: {args.agent_id}")
    # Print once; never log/store raw key.
    print(f"AGENT_KEY={raw_key}")
    await close_client()


if __name__ == "__main__":
    asyncio.run(main())
