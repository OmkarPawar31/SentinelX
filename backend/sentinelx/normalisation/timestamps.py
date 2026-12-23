from __future__ import annotations

from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo


def parse_syslog_timestamp(
    month: str,
    day: str,
    time_str: str,
    *,
    default_tz: str,
    default_year: int,
    now: datetime | None = None,
) -> datetime:
    """Parse syslog timestamp (no year/tz) into UTC.

    Uses LOG_DEFAULT_TZ/LOG_DEFAULT_YEAR with rollover heuristic:
    if parsed month is more than one month ahead of now, use previous year.
    """
    now = now or datetime.now(UTC)
    tz = ZoneInfo(default_tz)
    dt_str = f"{default_year} {month} {int(day):02d} {time_str}"
    local = datetime.strptime(dt_str, "%Y %b %d %H:%M:%S").replace(tzinfo=tz)
    now_local = now.astimezone(tz)
    # rollover: parsed month more than one month ahead of now means previous year
    if (local.month - now_local.month) > 1:
        local = local.replace(year=default_year - 1)
    return local.astimezone(UTC)


def ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def reject_future(
    dt: datetime, *, now: datetime | None = None, max_future: timedelta = timedelta(hours=24)
) -> bool:
    now = now or datetime.now(UTC)
    dt = ensure_utc(dt)
    return dt > (now + max_future)
