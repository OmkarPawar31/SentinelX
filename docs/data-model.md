# Data model (M0)

Source of truth: Pydantic models + `sentinelx/db/bootstrap.py` validators/indexes.
MongoDB `sentinelx` (regular collections; no time-series). TTL on `events.ingested_at` (30d).

Collections created in M0: events, alerts, incidents, users, agents, audit_log, feed_indicators, parse_failures, eval_runs.
See master prompt Section 6 for full field contracts; M0 enforces required-field validators for `events` and `alerts` and all listed indexes.
