# API

Base: `/api/v1`. All list endpoints are paginated (`items` + `next_cursor`, max page 200) and
return JSON errors as `{detail}` with no stack traces.

Security (all milestones):
- Login sets a JWT in an `HttpOnly`, `SameSite=Strict` cookie (`Secure` configurable).
- Non-GET browser routes require `Origin` == the CORS allowlist and `X-Requested-With: sentinelx`.
- RBAC via a dependency on every route; `viewer` never sees raw log lines in timelines.
- Ingest is authenticated with `X-Agent-Key` (no cookie/CSRF).

## System / auth
- `GET /health` (no auth) -> `{status:"ok"}`
- `POST /auth/login` -> sets cookie; generic errors; login rate limited (5/min/IP) + 5-failure lockout.
- `POST /auth/logout` -> clears cookie (audited).
- `GET /auth/me` -> `{username, role}` (requires auth).

## Ingest (M1)
- `POST /ingest/events` (agent key) -> validates envelope and size limits, parses `linux_auth` /
  `windows`, persists with dedup, queues only newly inserted events, returns `202`.

## Events (M1)
- `GET /events` filters: time range, `source`, `hostname`, `user`, `source_ip`, `event_type`;
  cursor paging on `(timestamp, _id)`. `viewer` receives no `raw`.

## Alerts (M2)
- `GET /alerts` filters: `status`, `severity`, `rule_id`, `start`, `end`; cursor paging on `(created_at, _id)`.
- `GET /alerts/{alert_id}` -> alert with evidence, enrichment, risk factors, ATT&CK tags.
- `PATCH /alerts/{alert_id}` (`analyst`/`admin`): `status`, `verdict`, `note`. Resolving requires a verdict.

## Incidents (M3)
- `GET /incidents` filters: `status`; sorted by `risk.score` desc; cursor paging.
- `GET /incidents/{incident_id}` -> follows `merged_into` to the primary incident.
- `GET /incidents/{incident_id}/timeline` -> merges live evidence events (or snapshots) with alert
  markers by event time; cursor paging; `viewer` gets no `raw`.
- `PATCH /incidents/{incident_id}` (`analyst`/`admin`): `status`, `note`. Closing requires a note.

## Rules
- `GET /rules`, `GET /rules/{rule_id}` -> read-only rule pack loaded from `rules/`.

## Stats (M4)
- `GET /stats/overview?hours=24` (any role) -> dashboard KPIs: events in window + per-hour series,
  open alerts, alerts in window + per-hour series + severity breakdown, open incidents, top source
  IPs, top ATT&CK tactics. Range `hours` is 1–168; every query is an indexed time-range match and is
  bounded (no unbounded scans).

## System metrics (M2)
- `GET /system/metrics` (`admin`) -> in-memory counters: `parsed`, `parse_failures`, `duplicates`,
  `late_events`, `queue_depth`, `alerts_created`, `key_cap_hits`.

## Evaluation (M5)
- `GET /eval/runs`, `GET /eval/runs/{id}` -> stored evaluation runs. (Delivered with M5.)
