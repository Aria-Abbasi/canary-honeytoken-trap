"""UTC time helpers.

Every timestamp persisted by the platform is a second-precision ISO-8601 string
with a trailing Z. Lexicographic ordering of those strings matches chronological
ordering, which keeps SQLite and PostgreSQL queries identical.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

ISO_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def utc_now() -> datetime:
    """Return the current time as a timezone aware UTC datetime."""
    return datetime.now(UTC)


def to_iso(moment: datetime) -> str:
    """Serialise a datetime to the canonical UTC timestamp format."""
    return moment.astimezone(UTC).strftime(ISO_FORMAT)


def parse_iso(value: str) -> datetime:
    """Parse a canonical UTC timestamp produced by to_iso."""
    return datetime.strptime(value, ISO_FORMAT).replace(tzinfo=UTC)


def epoch_minutes(moment: datetime) -> int:
    """Return whole minutes since the Unix epoch, the MAC time binding."""
    return int(moment.astimezone(UTC).timestamp() // 60)


def add_minutes(moment: datetime, minutes: int) -> datetime:
    """Return moment shifted by the requested number of minutes."""
    return moment + timedelta(minutes=minutes)


def hour_start(moment: datetime) -> datetime:
    """Truncate a datetime to the start of its UTC hour."""
    return moment.astimezone(UTC).replace(minute=0, second=0, microsecond=0)
