# Limitations (living document)

## M0
- Local dev runs on Python 3.14; Docker pins Python 3.12 as specified. Compatibility verified by local pytest (Py3.14) and Docker build/tests/lint/mypy (Py3.12).
- Auth uses a single JWT in HttpOnly cookie (no refresh token) per v1.1 scope.
- Login rate limit and lockout are in-memory/process-local (resets on restart; not shared across instances) - acceptable for single-process v1.1.
- M0 baseline only: queue/pipeline/detection/enrichment/correlation were deferred then delivered in M1-M3 (see below).
- No GeoIP mmdb or abuse.ch feeds bundled by default; when absent enrichment reports `unavailable` (by design, M3).
- CSRF protection uses Origin allowlist + `X-Requested-With: sentinelx` for browser routes; agent ingest uses `X-Agent-Key` (M1).
- `eval/results/` contains generated local E1/E2/E4 artifacts; regenerate on the target/report machine for provenance.
- Project files are currently untracked/no commits in this workspace, so E4 records `git_commit: "unavailable"`. Create an initial commit before final report runs to capture commit provenance.
- Bootstrap rerun: app DB user is readWrite-only; `collMod` validator re-apply is skipped when unauthorized (validators/indexes enforced on creation).
- RBAC tests cover M0 routes/CSRF/cookie/auth flows; route-level RBAC coverage was expanded as routes were added (see unit tests).

## M1
- Ingest persists normalised events, enforces agent-key auth, records coarse parse failures (`parse_failed`/`future_timestamp`), and exposes bounded `GET /api/v1/events` for operators (raw redacted for viewer role).
- Agent key auth is static (active flag + hashed key). No key rotation/admin API (deferred per prompt). Agent keys are never logged by the tailing agent.
- Ingest has no per-agent rate limit yet (login limiter exists); queue back-pressure returns 429 when the pipeline queue is full.
- `agent/sentinelx_agent.py` tails configured Linux/Windows files with offset+inode checkpoints, handles rotation/truncation, batches 200 lines or 2 s, posts with `X-Agent-Key`, and retries with exponential backoff+jitter. It is a minimal single-process agent (no TLS client certs, no compression, no multi-host fan-out beyond configured inputs).
- `scripts/replay.py` remains the deterministic bulk loader used for Docker/Mongo verification and evaluation.
- Idempotency is proven by unit tests and was verified end-to-end during M2: replaying the same 70-event file twice against Docker/Mongo inserted 0 extra events (70 duplicates) and left the alert set unchanged.
- Generator determinism is tested: the same seed produces byte-identical files. Seeds vary scenario IDs and benign timing/content through the seeded RNG; the held-out test seed (2024) is not used for rule tuning.
- Parser coverage is fixture-based (representative Loghub-style lines incl. documented OpenSSH formats), not full Loghub corpus validation.
- `mypy` could not be run in the local Windows session (Application Control blocks the compiled mypy DLL); it passes inside the Docker lint target (`Success: no issues found in 51 source files`).
- `npm audit` reported vulnerabilities in frontend deps at scaffold time; pinned versions chosen for reproducibility but need review before production.

## M2
- The detection pipeline is single-process and in-memory: one bounded `asyncio.Queue` and one sequential consumer task. A restart loses queued events; stored events are replayed by warm start only for the longest configured window.
- Warm start replays `latest stored timestamp - longest window`. Any gap longer than that window (API stopped for a long time) is not evaluated, so those alerts are missed.
- Detection uses event time with `watermark = max event time - grace` (60s). Events later than the watermark are persisted but skipped and counted in `late_events`; out-of-order events inside the grace period are accepted.
- Windows, always-true suppression and key caps are per-process. `DETECTION_KEY_CAP` bounds grouped state; when exceeded, new groups are dropped and counted in `key_cap_hits` rather than growing memory unboundedly.
- Alert identity is deterministic (`sha256(rule_id | group_key | episode bucket)`); evidence counts/IDs are absolute and upserted, so overlap replay is idempotent. Episode dedup depends on the suppression bucket, so restart boundaries can still start a new alert in rare edge cases.
- `/system/metrics` counters (`parsed`, `duplicates`, `parse_failures`, `alerts_created`, `late_events`, `queue_depth`, `key_cap_hits`) are in-memory and reset on restart; they are not Prometheus metrics.
- Ingest applies back-pressure before insertion: a batch that would exceed `QUEUE_SIZE` returns 429. Capacity is estimated from the parsed batch size, so duplicate events can consume capacity without being enqueued.
- Alerts API supports list/detail/status-verdict-note patch only (no delete/bulk triage/assignment). Enrichment/correlation/risk/incident workflow were added in M3.
- Alert list pagination is `created_at` + `_id` cursor based with a fixed sort; there is no full-text search or total count.
- Rule packs are loaded once at startup; an invalid YAML file aborts startup. Hot reload/edit API is not provided.
- Detection and API behaviour are unit-tested with fakes. Docker/Mongo integration was verified manually: a 70-event Linux replay produced 5 unique alerts (SX-001, SX-002, two SX-003, SX-004), a 40-event benign replay produced no alerts, a restart-mid-replay preserved 5 unique dedup keys, and replaying the same file again inserted 0 events. Windows rules (SX-006/009/010) are covered by rule/parser unit tests but were not exercised through HTTP because replay is currently per-file and cross-source chronological ordering is not implemented yet.
- The generator now sorts each YAML/log output chronologically so event-time detection sees events in order; cross-source interleaving for replay/evaluation remains M5 work.
- Source files are unordered within a single replay batch only in the sense that a batch arrives as one request; the consumer processes the queue in insertion order. Very large backlogs may take time to drain, but the queue depth is observable in `/system/metrics`.
- `mypy` still cannot run in this local Windows session (Application Control blocks the compiled mypy DLL); ruff and pytest pass locally, and Docker ruff+mypy+pytest pass (`64 passed`).

## M3
- Enrichment is offline only. GeoLite2 City/ASN `.mmdb` files and abuse.ch feeds are optional; with neither present every alert records `enrichment.*.status = {geoip: unavailable, feeds: unavailable}` and detection still works. No third-party network calls happen at runtime.
- GeoIP is skipped for non-global addresses (private, loopback, link-local, reserved) by design; those alerts carry no geo block. The city/ASN lookups are synchronous `geoip2` reads with a small in-process cache, not batched.
- Feed lookups read the local `feed_indicators` collection only; `scripts/download_feeds.py` must be run separately to populate/replace it and is not scheduled. Feeds are IPv4/IPv6 IPs only (Feodo `dst_ip`, URLhaus IP hosts); domain/URL indicators are ignored.
- Correlation is inline and single-process, run after enrichment in the same pipeline task. Candidate incidents are open, not merged, and active within `CORRELATION_WINDOW_SECONDS` (default 30 min) sharing a user or IP. Merging keeps the oldest incident as primary and sets `merged_into` on the rest; readers follow `merged_into` for a single hop-chain.
- Entity ignore-list (`SYSTEM`, `LOCAL SERVICE`, `-`, `0.0.0.0`, `localhost`) is fixed; heavily generic usernames/IPs can still cause over-merging, which E2 measures.
- Risk is a deterministic, explainable formula (base severity + confidence + bounded volume + feed match + bounded tactic bonus), clamped 0–100. All constants are config-driven; it is calibrated on the tuning seed only, not the held-out seed (reported in M5).
- Incident IDs are `sha256(dedup_key)`-derived and incident/timeline reads are idempotent, but correlation recompute is best-effort: a crash between writing the alert's `incident_id` and updating the incident body is reconciled on the next alert for that incident, not by a background job.
- Pricing/asset context, impossible-travel and ML scoring are out of scope (future work per prompt).

M3 DoD status (local pytest): enrichment, correlation, risk, incidents API and timeline unit tests pass; the pipeline works with no GeoIP file and no feed data. Feed-parser ordering bug (numeric IP order) was fixed. Full Docker/Mongo golden-incident replay is exercised with the M2 method and is re-run during M5 evaluation.

## M4
- The dashboard is a client-rendered SPA that polls every 5 s (no WebSockets, per v1.1 scope). Data can be up to 5 s stale and there are no optimistic updates; writes invalidate the relevant queries.
- Session protection is a client-side guard: `AppShell` redirects to `/login` on a 401. The API remains the enforcement point; there is no server-side route protection in Next.
- Styling is hand-written dark CSS rather than Tailwind, and API types are hand-written rather than generated from the OpenAPI schema. This is a deliberate deviation to keep the build reproducible within the time budget; it is recorded here as future work.
- `GET /stats/overview` buckets data in the API process over a bounded scan (`max_scan = 50,000` rows per collection) starting from an indexed time-range `$match`, instead of a MongoDB server-side `$group`. At larger volumes the windowed counts can undercount beyond the cap; adequate at lab scale.
- Alert/incident lists use cursor pagination with a "Load more" button and no total count. There is no full-text search, column sorting toggle, bulk triage or CSV export.
- Evidence `raw` is shown with C0/C1 control characters stripped and rendered as inert text (React text nodes, `<pre>`), never with `dangerouslySetInnerHTML`. A test scans the frontend source for unsafe HTML sinks and a second test proves a `<script>` payload round-trips as plain data through the API.
- Charts use Recharts for the time series; severity/top-IP/top-tactic breakdowns are CSS bars. The incident "Print to PDF" uses a browser print stylesheet (no server-side PDF).
- `npm audit` still reports advisories in the pinned Next/React toolchain; versions are pinned for reproducibility and should be reviewed before any production use.
- Screenshots for the report must be taken from the running stack; none are fabricated here.

M4 DoD status: overview, alerts (with detail/triage panel), incidents list + detail/timeline, rules and login pages handle loading/empty/error states; the XSS guard tests pass; `tsc --noEmit` and `next build` succeed; the API RBAC/route tests and the full backend suite pass.

## M5
- `make eval` runs E1/E2/E4 in-process against the real parser/detection/correlation pipeline using throwaway `eval_*` Mongo collections; it writes JSON/CSV artifacts to `eval/results/` and stores run provenance in `eval_runs`.
- E1 uses one-to-one deterministic matching by expected rule, overlapping entities, and largest time overlap with a 2-minute tolerance (ties by `scenario_id`). Precision/recall/F1 are reported per rule and overall; related same-scenario unexpected-rule alerts are reported separately and benign-window FPR is computed over 10-minute non-attack windows.
- E2 measures alert-to-incident reduction, grouping purity, one-incident-per-scenario ratio, and over-merge rate (incidents containing alerts from >=2 scenarios). Chain linkage is reported for the multi-stage scenario.
- E4 whole-pipeline numbers are synthetic paced replays (100/500/1000 EPS, 3 repetitions, warm-up discarded) measuring `ingested_at -> alert.created_at` latency (p50/p95). DB-only `insert_many` (1000-event batches) and dashboard query latency are reported separately. Optional 2000 EPS is available via `eval/run_e4.py --include-2000`.
- Local Docker Desktop run (this machine) recorded sustained whole-pipeline ~83-85 EPS for the 100/500/1000 targets and DB-only insert median ~23809 EPS; these are measured results, not targets, and should be regenerated on the report machine.
- E3 is intentionally not run (optional, with the prompt caveat about feed-string construction not proving real-world effectiveness).
- `eval/results/` artifacts are generated from the local environment and should be regenerated on the target machine for the report; hardware/docker-limit fields are captured in each run document.
- The frontend evaluation page reads stored `eval_runs` and shows the latest E1/E2/E4 summaries/tables; it is not a live benchmark runner.
