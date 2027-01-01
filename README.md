# SentinelX Light

Compact SIEM (internship project). See `docs/` and the master prompt in `../research/`.

## Quick start (M0)

```bash
cp .env.example .env
# set JWT_SECRET to a random >=32-byte value
docker compose up --build -d
docker compose run --rm api python -m sentinelx.db.bootstrap
docker compose run --rm api python /app/scripts/seed_admin.py --username admin --password 'ChangeMeNow123!' --role admin
```

Open http://127.0.0.1:3000

## Verify M0
- `docker compose ps` shows mongo/api/frontend healthy
- Run bootstrap twice (idempotent)
- `pytest -q` (RBAC matrix + cookie-flag tests)

## Latest verification (2027-01-01, local Docker)
- `docker compose up -d` restored stack; `/api/v1/health` OK; `QUEUE_SIZE=10000` confirmed.
- Unit tests (docker, no-deps): `134 passed, 3 skipped`.
- Lint: `ruff check` passed.
- E1: seed1337 TP=7 FP=0 FN=4 F1=0.7778; seed2024 TP=11 FP=0 FN=0 F1=1.0.
- E2: both seeds reduction 1.375x, purity 1.0, chain_linked=True.
- E4: performance run completed; artifacts in `eval/results/e4_performance.json`.
- Compose integration (`SENTINELX_COMPOSE_INTEGRATION=1`): `2 passed, 1 skipped` (429 overflow case skipped at default queue size).

## Generate, replay and triage (M1/M2)

```bash
docker compose run --rm api python /app/scripts/create_agent.py --agent-id lab --name lab
# copy the printed AGENT_KEY, then:
docker compose run --rm api python /app/datasets/generator/generate.py --seed 1
docker compose run --rm api python /app/scripts/replay.py \
  --file /app/datasets/generated/linux_auth_seed1.log \
  --url http://api:8000/api/v1/ingest/events \
  --agent-id lab --agent-key "<AGENT_KEY>" \
  --source linux_auth --hostname linux-host-01 \
  --dataset-id synthetic-seed-1
```

Tailing agent (M1): configure `agent/config.example.yaml`, export `SENTINELX_AGENT_KEY`, then run
`python agent/sentinelx_agent.py --config agent/config.example.yaml --once` (or omit `--once` to
poll continuously). The agent keeps offset+inode checkpoints and never logs the key.

- Swagger UI: http://127.0.0.1:8000/docs
- Events: `GET /api/v1/events` (filters + cursor; raw hidden for viewer)
- Alerts: `GET /api/v1/alerts`, `GET /api/v1/alerts/{alert_id}`,
  `PATCH /api/v1/alerts/{alert_id}` (analyst/admin; resolving requires a verdict)
- Incidents: `GET /api/v1/incidents`, `GET /api/v1/incidents/{id}`,
  `GET /api/v1/incidents/{id}/timeline`, `PATCH /api/v1/incidents/{id}` (closing requires a note)
- Stats: `GET /api/v1/stats/overview?hours=24` (any role)
- Rules (read-only): `GET /api/v1/rules`, `GET /api/v1/rules/{rule_id}`
- Metrics (admin): `GET /api/v1/system/metrics`

## Dashboard (M4)

The Next.js dashboard (React 19, TypeScript strict, TanStack Query, Recharts) polls the API every
5 s and renders:

- `/login` - sign in; generic errors; redirects when a session already exists.
- `/` - overview KPIs (events, open alerts, open incidents), events/alerts over time, severity
  breakdown, top source IPs and top ATT&CK tactics.
- `/alerts` - filterable table with a detail panel (evidence with inert `raw`, enrichment status,
  risk-factor breakdown, ATT&CK tags) and analyst/admin triage controls.
- `/incidents` and `/incidents/[id]` - list ranked by risk, detail with timeline, entities, notes,
  status control and a print stylesheet (browser Print to one-page summary).
- `/rules` - read-only rule pack.
- `/evaluation` - latest stored E1/E2/E4 results from `eval_runs`.

Every page has loading, empty and error states. Log content is rendered as text only (no
`dangerouslySetInnerHTML`); a test enforces this. Run `npm run build` in `frontend/` to type-check
(TypeScript strict) and build the production bundle.

## Evaluation (M5)

```bash
make eval
```

This runs `eval/run_e1.py`, `eval/run_e2.py`, and `eval/run_e4.py` in Docker, writes JSON/CSV to
`eval/results/`, and stores run summaries in MongoDB `eval_runs` for `/evaluation`. E4 measures
whole-pipeline latency from `ingested_at` to `alert.created_at` and reports DB-only insert rate
separately.

For run provenance, record a real commit (`git init && git add ... && git commit ...`) before final
eval, or pass `SENTINELX_GIT_COMMIT=<sha>` when running eval (the harness also accepts
`GIT_COMMIT`/`GIT_SHA`).

## Compose integration tests

Unit tests (`pytest -q`) use fakes. Real compose-flow tests live in `tests/integration/` and are
skipped by default. With the stack up:

```bash
# stack must be running (make up + bootstrap + seed-admin)
$env:SENTINELX_COMPOSE_INTEGRATION='1'; pytest -q tests/integration
```

The 429 queue-overflow case additionally requires running the API with a small `QUEUE_SIZE` and
setting `SENTINELX_EXPECT_QUEUE_SIZE`.


## Notes
- No API keys / no GeoIP file required. Missing enrichment is reported as `unavailable`.
- Pin: Docker Python 3.12, Node 24. Local dev may use Python 3.14 (documented limitation).
