# Architecture

## Topology
- `frontend` (Next.js 15 App Router, React 19, TypeScript strict) is a client-rendered SPA that polls
  `api` every 5 s via TanStack Query. Recharts draws the time-series charts.
- `api` (FastAPI, Python 3.12) is one process: HTTP routes + one background pipeline task. It
  validates auth/RBAC/CSRF, reads/writes MongoDB, and exposes `/api/v1/*`.
- `mongo` (MongoDB 7, auth on) stores all state. App user has `readWrite` on `sentinelx` only.
- Networks: `backend` (mongo, api), `edge` (api, frontend). Only `127.0.0.1:3000/8000` published.

## Request ↔ pipeline flow
```
agent/replay --X-Agent-Key--> POST /ingest/events
   validate envelope/size -> parse -> normalise -> validate
   insert_many(events, unordered)  (dedup_hash unique; dupes ignored)
   enqueue only newly inserted events (bounded asyncio.Queue)
            |
            v
ONE sequential consumer: detect (event-time windows) -> alert upsert
   -> enrich (offline GeoIP + local feeds) -> risk -> correlate into incident
            |
            v
MongoDB (events, alerts, incidents, ...) <-- read API <-- dashboard (5 s polling)
```

## Milestone coverage
- **M0**: config, bootstrap/indexes/validators, auth (Argon2id + JWT HttpOnly cookie), RBAC,
  audit log, CSRF (`Origin` + `X-Requested-With`), login shell.
- **M1**: agent-key ingest, Linux auth + Windows Security/Sysmon parsers, dedup, `parse_failures`,
  replay script, file-tailing agent (`agent/sentinelx_agent.py`) with checkpointed batching/retry,
  and deterministic generator with labels.
- **M2**: rule DSL + loader, detection engine (stateless/threshold/distinct_count/sequence),
  bounded queue + single consumer, warm start, alerts API, rules API, system metrics.
- **M3**: offline enrichment (GeoLite2 + local abuse.ch feeds), entity-based correlation with
  deterministic incident IDs and `merged_into`, explainable risk score, incidents API + timeline.
- **M4**: `GET /stats/overview` (indexed, time-bounded aggregation) and the dashboard pages
  (overview, alerts + triage panel, incidents list + detail/timeline, rules, login) with 5 s
  polling, loading/empty/error states, inert text rendering, and a print stylesheet.
- **M5**: E1/E2/E4 evaluation harness + scripts (`make eval`), reproducible JSON/CSV artifacts in
  `eval/results/`, stored `eval_runs` provenance, and an evaluation dashboard page.

## Design invariants (unchanged)
Persist before detect; idempotent writes (unique `dedup_hash`, upserted alerts on `dedup_key`,
deterministic incident IDs); one consumer for ordering; event time with a watermark/grace period;
warm-start replay with a seen-ID set; bounded memory and queue back-pressure.
