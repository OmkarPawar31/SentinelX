from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sentinelx.db.repositories import AlertRepository, IncidentRepository
from sentinelx.risk.scoring import RiskConfig, incident_risk

INCIDENT_NAMESPACE = uuid.UUID("c3d4e5f6-7081-492a-8b3c-4d5e6f708192")
# "0.0.0.0" is a sentinel entity value here, not a bind address.
IGNORED_ENTITIES = {"system", "local service", "-", "0.0.0.0", "localhost", ""}  # noqa: S104


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _as_datetime(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return _ensure_utc(value)
    return None


def _string_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item) for item in value if item is not None]


def incident_id_for(dedup_key: str) -> str:
    return str(uuid.uuid5(INCIDENT_NAMESPACE, dedup_key))


def _clean_entity(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if cleaned.lower() in IGNORED_ENTITIES:
        return None
    return cleaned


def entities_for(alert: dict[str, Any]) -> tuple[list[str], list[str]]:
    entities = alert.get("entities")
    if not isinstance(entities, dict):
        return [], []
    users: list[str] = []
    ips: list[str] = []
    user = _clean_entity(entities.get("user"))
    ip = _clean_entity(entities.get("source_ip"))
    if user:
        users.append(user)
    if ip:
        ips.append(ip)
    return users, ips


def _attack_values(alert: dict[str, Any]) -> tuple[list[str], list[str]]:
    tactics: list[str] = []
    techniques: list[str] = []
    attack = alert.get("attack")
    if not isinstance(attack, list):
        return tactics, techniques
    for item in attack:
        if not isinstance(item, dict):
            continue
        tactic = item.get("tactic")
        technique = item.get("technique_id")
        if isinstance(tactic, str):
            tactics.append(tactic)
        if isinstance(technique, str):
            techniques.append(technique)
    return tactics, techniques


def _alert_score(alert: dict[str, Any]) -> int:
    risk = alert.get("risk")
    if isinstance(risk, dict):
        score = risk.get("score")
        if isinstance(score, int):
            return max(0, min(100, score))
    return 0


def _title(tactics: list[str], users: list[str], ips: list[str]) -> str:
    tactic = tactics[0] if tactics else "suspicious"
    entity = users[0] if users else (ips[0] if ips else "unknown entity")
    return f"{tactic} activity involving {entity}"


@dataclass(frozen=True)
class IncidentAssignment:
    incident_id: str
    created: bool


class Correlator:
    def __init__(
        self,
        *,
        alerts: AlertRepository,
        incidents: IncidentRepository,
        risk_config: RiskConfig,
        window_seconds: int = 1800,
    ) -> None:
        self._alerts = alerts
        self._incidents = incidents
        self._risk = risk_config
        self._window = timedelta(seconds=window_seconds)

    async def assign(self, alert: dict[str, Any]) -> IncidentAssignment:
        alert_id = str(alert["alert_id"])

        existing = await self._incidents.find_by_alert(alert_id)
        if existing is not None:
            primary = await self._incidents.get_primary(str(existing["incident_id"]))
            if primary is not None:
                primary_id = str(primary["incident_id"])
                await self._incidents.add_alerts(primary_id, [alert_id])
                await self._alerts.set_incident(alert_id, primary_id)
                await self._recompute(primary_id)
                return IncidentAssignment(primary_id, created=False)

        users, ips = entities_for(alert)
        first_event_at = _as_datetime(alert.get("first_event_at"))
        if first_event_at is None:
            first_event_at = _as_datetime(alert.get("created_at")) or datetime.now(UTC)
        cutoff = first_event_at - self._window
        candidates = await self._incidents.find_candidates(
            users=users, ips=ips, cutoff=cutoff
        )

        created = False
        if not candidates:
            primary_id = incident_id_for(str(alert["dedup_key"]))
            defaults = self._initial_incident(primary_id, alert, users, ips)
            _, created = await self._incidents.ensure(primary_id, defaults)
        else:
            ordered = sorted(
                candidates,
                key=lambda doc: (
                    _as_datetime(doc.get("created_at")) or datetime.min.replace(tzinfo=UTC),
                    str(doc.get("incident_id")),
                ),
            )
            primary = ordered[0]
            primary_id = str(primary["incident_id"])
            for other in ordered[1:]:
                other_id = str(other["incident_id"])
                other_alert_ids = _string_list(other.get("alert_ids"))
                await self._incidents.add_alerts(primary_id, other_alert_ids)
                await self._alerts.set_incident_for_alerts(other_alert_ids, primary_id)
                await self._incidents.set_merged_into(other_id, primary_id)

        await self._incidents.add_alerts(primary_id, [alert_id])
        await self._alerts.set_incident(alert_id, primary_id)
        await self._recompute(primary_id)
        return IncidentAssignment(primary_id, created=created)

    def _initial_incident(
        self,
        incident_id: str,
        alert: dict[str, Any],
        users: list[str],
        ips: list[str],
    ) -> dict[str, Any]:
        first_event_at = _as_datetime(alert.get("first_event_at")) or datetime.now(UTC)
        created_at = _as_datetime(alert.get("created_at")) or first_event_at
        last_activity = _as_datetime(alert.get("last_event_at")) or first_event_at
        tactics, techniques = _attack_values(alert)
        tactics = sorted(set(tactics))
        techniques = sorted(set(techniques))
        risk = incident_risk(
            alert_scores=[_alert_score(alert)], tactics=tactics, config=self._risk
        )
        return {
            "incident_id": incident_id,
            "title": _title(tactics, users, ips),
            "status": "open",
            "created_at": created_at,
            "last_activity": last_activity,
            "alert_ids": [],
            "entities": {"users": users, "ips": ips},
            "tactics": tactics,
            "techniques": techniques,
            "risk": risk,
            "merged_into": None,
            "notes": [],
        }

    async def _recompute(self, incident_id: str) -> None:
        incident = await self._incidents.get(incident_id)
        if incident is None:
            return
        alert_ids = _string_list(incident.get("alert_ids"))
        alerts = await self._alerts.get_many_by_alert_ids(alert_ids)
        if not alerts:
            return

        users: set[str] = set()
        ips: set[str] = set()
        tactics: set[str] = set()
        techniques: set[str] = set()
        scores: list[int] = []
        last_activity = _as_datetime(incident.get("last_activity"))

        for alert in alerts:
            alert_users, alert_ips = entities_for(alert)
            users.update(alert_users)
            ips.update(alert_ips)
            alert_tactics, alert_techniques = _attack_values(alert)
            tactics.update(alert_tactics)
            techniques.update(alert_techniques)
            scores.append(_alert_score(alert))
            stamp = _as_datetime(alert.get("last_event_at"))
            if stamp is not None and (last_activity is None or stamp > last_activity):
                last_activity = stamp

        sorted_users = sorted(users)
        sorted_ips = sorted(ips)
        sorted_tactics = sorted(tactics)
        sorted_techniques = sorted(techniques)
        risk = incident_risk(
            alert_scores=scores, tactics=sorted_tactics, config=self._risk
        )
        fields: dict[str, Any] = {
            "title": _title(sorted_tactics, sorted_users, sorted_ips),
            "entities": {"users": sorted_users, "ips": sorted_ips},
            "tactics": sorted_tactics,
            "techniques": sorted_techniques,
            "risk": risk,
        }
        if last_activity is not None:
            fields["last_activity"] = last_activity
        await self._incidents.update_fields(incident_id, fields)
