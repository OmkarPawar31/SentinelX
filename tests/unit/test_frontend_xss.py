from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from httpx import AsyncClient

CSRF = {"Origin": "http://127.0.0.1:3000", "X-Requested-With": "sentinelx"}
FRONTEND_SRC = Path(__file__).resolve().parents[2] / "frontend" / "src"

# HTML sinks that would let attacker-controlled log/username/command-line text run.
FORBIDDEN = (
    "dangerouslySetInnerHTML",
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "document.write",
    "eval(",
)


def test_frontend_never_uses_raw_html_sinks() -> None:
    assert FRONTEND_SRC.is_dir(), f"frontend source not found at {FRONTEND_SRC}"
    offenders: list[str] = []
    for path in FRONTEND_SRC.rglob("*"):
        if path.suffix not in {".ts", ".tsx"}:
            continue
        text = path.read_text(encoding="utf-8")
        for needle in FORBIDDEN:
            if needle in text:
                offenders.append(f"{path.relative_to(FRONTEND_SRC)}: {needle}")
    assert not offenders, "Unsafe HTML sinks found: " + "; ".join(offenders)


async def _login(client: AsyncClient, fake_db: Any) -> None:
    fake_db.users.docs["admin"]["role"] = "analyst"
    response = await client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "ChangeMeNow123!"},
        headers=CSRF,
    )
    assert response.status_code == 200


@pytest.mark.asyncio
async def test_script_tag_in_log_content_is_returned_as_inert_data(
    client: AsyncClient, fake_db: Any
) -> None:
    payload = "<script>alert('xss')</script>"
    doc = fake_db.alerts.seed(
        alert_id="xss-1",
        rule_id="SX-006",
        rule_version=1,
        title="Suspicious PowerShell",
        severity="high",
        status="new",
        verdict=None,
        created_at="2026-01-01T00:00:00Z",
        first_event_at="2026-01-01T00:00:00Z",
        last_event_at="2026-01-01T00:00:00Z",
        event_count=1,
        evidence_event_ids=["e1"],
        evidence_snapshot=[
            {
                "event_id": "e1",
                "timestamp": "2026-01-01T00:00:00Z",
                "event_type": "process_created",
                "user": payload,
                "process": {"cmdline": payload},
                "raw": payload,
            }
        ],
        entities={"user": payload, "source_ip": "8.8.8.8", "hostname": "web-01"},
        attack=[],
        incident_id=None,
        dedup_key="dedup-xss",
        notes=[],
        dataset_id="ds-xss",
    )
    assert doc is not None
    await _login(client, fake_db)

    response = await client.get("/api/v1/alerts/xss-1")
    assert response.status_code == 200
    body = response.json()
    assert body["entities"]["user"] == payload
    assert body["evidence_snapshot"][0]["process"]["cmdline"] == payload
    # The API must never pre-render HTML; the SPA escapes it as text.
    assert "<script>" in body["evidence_snapshot"][0]["raw"]
