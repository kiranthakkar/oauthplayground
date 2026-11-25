"""Timestamp formatting shared by discovery and profiles."""
from datetime import UTC, datetime


def now():
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")
