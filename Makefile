SHELL := /bin/sh

.PHONY: up down build bootstrap seed-admin test lint fmt eval

up:
	docker compose up --build -d

down:
	docker compose down

build:
	docker compose build

bootstrap:
	docker compose run --rm api python -m sentinelx.db.bootstrap

seed-admin:
	docker compose run --rm api python /app/scripts/seed_admin.py --username admin --password 'ChangeMeNow123!' --role admin

test:
	docker compose run --rm api pytest -q

lint:
	docker compose run --rm api ruff check --config /app/pyproject.toml sentinelx /app/scripts /app/datasets/generator /app/tests /app/eval /app/agent
	docker compose run --rm api mypy --config-file /app/pyproject.toml sentinelx

eval:
	docker compose run --rm api python eval/run_e1.py
	docker compose run --rm api python eval/run_e2.py
	docker compose run --rm api python eval/run_e4.py
