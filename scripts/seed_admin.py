from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

# Allow `python scripts/seed_admin.py` from /app in container.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sentinelx.config import get_settings
from sentinelx.db.client import close_client, get_db
from sentinelx.security.passwords import hash_password


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--username", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--role", choices=["admin", "analyst", "viewer"], required=True)
    args = parser.parse_args()

    settings = get_settings()
    db = get_db(settings)
    existing = await db.users.find_one({"username": args.username})
    doc = {
        "username": args.username,
        "password_hash": hash_password(args.password),
        "role": args.role,
        "active": True,
        "failed_logins": 0,
        "locked_until": None,
    }
    if existing:
        await db.users.update_one({"_id": existing["_id"]}, {"$set": doc})
        print(f"updated user: {args.username}")
    else:
        await db.users.insert_one(doc)
        print(f"created user: {args.username}")
    await close_client()


if __name__ == "__main__":
    asyncio.run(main())
