from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parents[2]
BASE_URL = os.environ.get("SENTINELX_API_URL", "http://127.0.0.1:8000/api/v1")
COMPOSE = ["docker", "compose"]
COMPOSE_ENV_BLOCKLIST = frozenset(
    {
        "APP_ENV",
        "MONGO_URI",
        "MONGO_DB",
        "MONGO_APP_USERNAME",
        "MONGO_APP_PASSWORD",
        "MONGO_INITDB_ROOT_USERNAME",
        "MONGO_INITDB_ROOT_PASSWORD",
        "JWT_SECRET",
        "JWT_ISSUER",
        "JWT_AUDIENCE",
        "CORS_ORIGIN",
        "COOKIE_SECURE",
        "LOG_DEFAULT_YEAR",
    }
)
ADMIN_USER = os.environ.get("SENTINELX_ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("SENTINELX_ADMIN_PASS", "ChangeMeNow123!")
CSRF = {"Origin": "http://127.0.0.1:3000", "X-Requested-With": "sentinelx"}


def _enabled() -> bool:
    return os.environ.get("SENTINELX_COMPOSE_INTEGRATION") == "1"


def _run(
    *args: str,
    check: bool = True,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    compose_env = {
        key: value
        for key, value in os.environ.items()
        if key not in COMPOSE_ENV_BLOCKLIST
    }
    compose_env.update(env or {})
    return subprocess.run(
        [*COMPOSE, *args],
        cwd=ROOT,
        check=check,
        capture_output=True,
        text=True,
        env=compose_env,
    )


def _api_ready() -> bool:
    try:
        r = httpx.get(f"{BASE_URL}/health", timeout=3.0)
        return r.status_code == 200
    except Exception:
        return False


def _wait_api(timeout: float = 120.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if _api_ready():
            return
        time.sleep(2)
    raise RuntimeError("API did not become healthy")


def _login(client: httpx.Client) -> None:
    r = client.post(
        "/auth/login",
        json={"username": ADMIN_USER, "password": ADMIN_PASS},
        headers=CSRF,
    )
    assert r.status_code == 200, r.text


def _create_agent() -> tuple[str, str]:
    agent_id = f"itest-{int(time.time() * 1000)}"
    proc = _run(
        "run",
        "--rm",
        "-T",
        "api",
        "python",
        "/app/scripts/create_agent.py",
        "--agent-id",
        agent_id,
        "--name",
        agent_id,
    )
    key = None
    for line in proc.stdout.splitlines():
        if line.startswith("AGENT_KEY="):
            key = line.split("=", 1)[1].strip()
    assert key, proc.stdout + proc.stderr
    return agent_id, key


def _ensure_dataset() -> str:
    path = "/app/datasets/generated/linux_auth_seed1.log"
    _run(
        "run",
        "--rm",
        "-T",
        "api",
        "python",
        "/app/datasets/generator/generate.py",
        "--seed",
        "1",
    )
    return path


def _ingest_file(
    client: httpx.Client,
    *,
    agent_id: str,
    agent_key: str,
    source: str,
    host: str,
    dataset_id: str,
    container_path: str,
) -> dict[str, Any]:
    proc = _run(
        "exec",
        "-T",
        "api",
        "python",
        "-c",
        f"from pathlib import Path; print(Path({container_path!r}).read_text(encoding='utf-8'))",
    )
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    events = [
        {"json": json.loads(line)} if source == "windows" else {"line": line}
        for line in lines
    ]
    r = client.post(
        "/ingest/events",
        json={
            "agent_id": agent_id,
            "source": source,
            "hostname": host,
            "dataset_id": dataset_id,
            "events": events,
        },
        headers={"X-Agent-Key": agent_key},
    )
    assert r.status_code == 200, r.text
    return r.json()


def _wait_for_alerts(
    client: httpx.Client,
    dataset_id: str,
    *,
    timeout: float = 30.0,
) -> list[dict[str, Any]]:
    deadline = time.time() + timeout
    while time.time() < deadline:
        items = client.get("/alerts", params={"limit": 100}).json()["items"]
        matches = [a for a in items if a.get("dataset_id") == dataset_id]
        if matches:
            return matches
        time.sleep(1)
    return []


def _dotenv_values() -> dict[str, str]:
    values: dict[str, str] = {}
    for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()
    return values


def _reset_compose_state() -> None:
    env = _dotenv_values()
    user = env["MONGO_INITDB_ROOT_USERNAME"]
    password = env["MONGO_INITDB_ROOT_PASSWORD"]
    script = (
        "const db = db.getSiblingDB(process.env.MONGO_DB);"
        "db.events.deleteMany({});"
        "db.alerts.deleteMany({});"
        "db.incidents.deleteMany({});"
        "db.parse_failures.deleteMany({});"
        "db.audit_log.deleteMany({});"
    )
    _run(
        "exec",
        "-T",
        "-e",
        f"MONGO_DB={env['MONGO_DB']}",
        "mongo",
        "mongosh",
        "--quiet",
        "--username",
        user,
        "--password",
        password,
        "--authenticationDatabase",
        "admin",
        "--eval",
        script,
    )
    _run("restart", "api")
    _wait_api()


@pytest.fixture(scope="module")
def compose_stack() -> None:
    if not _enabled():
        pytest.skip("Set SENTINELX_COMPOSE_INTEGRATION=1 with the compose stack running")
    if not _api_ready():
        pytest.skip("SentinelX compose API is not reachable at SENTINELX_API_URL")
    _reset_compose_state()


@pytest.fixture()
def client(compose_stack: None) -> httpx.Client:
    with httpx.Client(base_url=BASE_URL, timeout=30.0) as c:
        yield c


def test_replay_and_duplicate_replay(client: httpx.Client) -> None:
    container_path = _ensure_dataset()
    agent_id, agent_key = _create_agent()
    dataset = f"itest-replay-{agent_id}"

    first = _ingest_file(
        client,
        agent_id=agent_id,
        agent_key=agent_key,
        source="linux_auth",
        host="linux-host-01",
        dataset_id=dataset,
        container_path=container_path,
    )
    assert first["inserted"] > 0
    assert first["duplicates"] == 0

    _login(client)
    ds_alerts = _wait_for_alerts(client, dataset)
    assert ds_alerts, "expected alerts after replay"
    before_ids = sorted(a["alert_id"] for a in ds_alerts)

    second = _ingest_file(
        client,
        agent_id=agent_id,
        agent_key=agent_key,
        source="linux_auth",
        host="linux-host-01",
        dataset_id=dataset,
        container_path=container_path,
    )
    assert second["inserted"] == 0
    assert second["duplicates"] == first["received"]

    time.sleep(2)
    after = [
        a
        for a in client.get("/alerts", params={"limit": 100}).json()["items"]
        if a.get("dataset_id") == dataset
    ]
    assert sorted(a["alert_id"] for a in after) == before_ids


def test_api_restart_warm_start_preserves_dedup(client: httpx.Client) -> None:
    container_path = _ensure_dataset()
    agent_id, agent_key = _create_agent()
    dataset = f"itest-restart-{agent_id}"

    res = _ingest_file(
        client,
        agent_id=agent_id,
        agent_key=agent_key,
        source="linux_auth",
        host="linux-host-01",
        dataset_id=dataset,
        container_path=container_path,
    )
    assert res["inserted"] > 0

    _login(client)
    before = _wait_for_alerts(client, dataset)
    assert before

    _run("restart", "api")
    _wait_api()
    time.sleep(2)

    with httpx.Client(base_url=BASE_URL, timeout=30.0) as fresh:
        _login(fresh)
        after = [
            a
            for a in fresh.get("/alerts", params={"limit": 100}).json()["items"]
            if a.get("dataset_id") == dataset
        ]
        assert sorted(a["alert_id"] for a in after) == sorted(
            a["alert_id"] for a in before
        )

        replay = _ingest_file(
            fresh,
            agent_id=agent_id,
            agent_key=agent_key,
            source="linux_auth",
            host="linux-host-01",
            dataset_id=dataset,
            container_path=container_path,
        )
        assert replay["inserted"] == 0
        assert replay["duplicates"] == replay["received"]
        time.sleep(2)
        after_replay = [
            a
            for a in fresh.get("/alerts", params={"limit": 100}).json()["items"]
            if a.get("dataset_id") == dataset
        ]
        assert sorted(a["alert_id"] for a in after_replay) == sorted(
            a["alert_id"] for a in before
        )


def test_queue_overflow_returns_429(client: httpx.Client) -> None:
    agent_id, agent_key = _create_agent()
    proc = _run(
        "exec",
        "-T",
        "api",
        "python",
        "-c",
        "from sentinelx.config import get_settings; print(get_settings().queue_size)",
    )
    queue_size = int(os.environ.get("SENTINELX_EXPECT_QUEUE_SIZE") or proc.stdout.strip())
    if queue_size > 1000:
        pytest.skip(
            "Set QUEUE_SIZE<=1000 on the API and SENTINELX_EXPECT_QUEUE_SIZE to test 429"
        )
    batch = queue_size + 5
    events = [
        {
            "line": (
                f"Dec 10 06:55:{i % 60:02d} lab sshd[24200]: Failed password "
                f"for invalid user webmaster from 173.234.31.186 port {30000 + i} ssh2"
            )
        }
        for i in range(batch)
    ]
    payload = {
        "agent_id": agent_id,
        "source": "linux_auth",
        "hostname": "lab",
        "dataset_id": f"itest-429-{agent_id}",
        "events": events,
    }
    r = client.post("/ingest/events", json=payload, headers={"X-Agent-Key": agent_key})
    assert r.status_code == 429, r.text
    assert "queue" in r.json().get("detail", "").lower()
