from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest
from httpx import AsyncClient

CSRF = {"Origin": "http://127.0.0.1:3000", "X-Requested-With": "sentinelx"}


async def _login(client: AsyncClient, fake_db: Any, role: str = "admin") -> None:
    fake_db.users.docs["admin"]["role"] = role
    response = await client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "ChangeMeNow123!"},
        headers=CSRF,
    )
    assert response.status_code == 200


def _seed(fake_db: Any) -> None:
    fake_db.eval_runs.seed(
        run_id="E1-old",
        kind="E1",
        generated_at=datetime(2026, 1, 1, tzinfo=UTC),
        metrics={"f1": 0.5},
        hardware={},
        dataset_id="synthetic-seed-1337",
        seed=1337,
        notes="",
    )
    fake_db.eval_runs.seed(
        run_id="E1-new",
        kind="E1",
        generated_at=datetime(2026, 2, 1, tzinfo=UTC),
        metrics={"f1": 1.0},
        hardware={},
        dataset_id="synthetic-seed-2024",
        seed=2024,
        notes="",
    )
    fake_db.eval_runs.seed(
        run_id="E4-perf",
        kind="E4",
        generated_at=datetime(2026, 2, 2, tzinfo=UTC),
        metrics={"events_inserted": 10000},
        hardware={"cpu_count": 4},
        dataset_id="performance-10000",
        seed=0,
        notes="",
    )


@pytest.mark.asyncio
async def test_eval_runs_requires_auth(client: AsyncClient) -> None:
    response = await client.get("/api/v1/eval/runs")
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_list_runs_newest_first(client: AsyncClient, fake_db: Any) -> None:
    _seed(fake_db)
    await _login(client, fake_db)

    response = await client.get("/api/v1/eval/runs")
    assert response.status_code == 200
    items = response.json()["items"]
    assert [item["run_id"] for item in items] == ["E4-perf", "E1-new", "E1-old"]
    assert items[0]["metrics"]["events_inserted"] == 10000


@pytest.mark.asyncio
async def test_get_run_by_id(client: AsyncClient, fake_db: Any) -> None:
    _seed(fake_db)
    await _login(client, fake_db)

    response = await client.get("/api/v1/eval/runs/E1-new")
    assert response.status_code == 200
    payload = response.json()
    assert payload["metrics"]["f1"] == 1.0
    assert payload["dataset_id"] == "synthetic-seed-2024"
    assert "generated_at" in payload


@pytest.mark.asyncio
async def test_get_run_unknown_is_404(client: AsyncClient, fake_db: Any) -> None:
    await _login(client, fake_db)
    response = await client.get("/api/v1/eval/runs/missing")
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_list_runs_empty(client: AsyncClient, fake_db: Any) -> None:
    await _login(client, fake_db)
    response = await client.get("/api/v1/eval/runs")
    assert response.status_code == 200
    assert response.json() == {"items": []}
