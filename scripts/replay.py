from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import httpx


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", required=True, help="JSONL events file")
    ap.add_argument("--url", default="http://127.0.0.1:8000/api/v1/ingest/events")
    ap.add_argument("--agent-id", required=True)
    ap.add_argument("--agent-key", required=True)
    ap.add_argument("--source", choices=["linux_auth", "windows"], required=True)
    ap.add_argument("--hostname", default="replay-host")
    ap.add_argument("--dataset-id", default=None)
    ap.add_argument("--eps", type=float, default=100.0, help="events per second")
    ap.add_argument("--batch-size", type=int, default=200)
    args = ap.parse_args()

    lines = Path(args.file).read_text(encoding="utf-8").splitlines()
    events = []
    for line in lines:
        if not line.strip():
            continue
        if args.source == "windows":
            events.append({"json": json.loads(line)})
        else:
            events.append({"line": line})

    batch_size = max(1, args.batch_size)
    delay = batch_size / max(args.eps, 0.1)
    sent = 0
    with httpx.Client(timeout=30.0) as client:
        for i in range(0, len(events), batch_size):
            batch = events[i : i + batch_size]
            payload = {
                "agent_id": args.agent_id,
                "source": args.source,
                "hostname": args.hostname,
                "dataset_id": args.dataset_id,
                "events": batch,
            }
            r = client.post(args.url, json=payload, headers={"X-Agent-Key": args.agent_key})
            r.raise_for_status()
            sent += len(batch)
            print(r.json())
            if i + batch_size < len(events):
                time.sleep(delay)
    print(f"sent={sent}")


if __name__ == "__main__":
    main()
