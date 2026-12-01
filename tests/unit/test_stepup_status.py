"""How a challenge's status is derived (feature 013, OSS-5b)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from agentic_auth.services.stepup_listing import derive_status

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    ("approved_at", "declined_at", "expires_at", "expected"),
    [
        (NOW, None, NOW + timedelta(minutes=1), "approved"),
        (None, NOW, NOW + timedelta(minutes=1), "declined"),
        (None, None, NOW - timedelta(seconds=1), "expired"),
        (None, None, NOW, "expired"),
        (None, None, NOW + timedelta(seconds=1), "pending"),
        # Answered just before the deadline: the answer wins over the clock.
        (NOW - timedelta(seconds=1), None, NOW - timedelta(microseconds=1), "approved"),
        (None, None, None, "pending"),
    ],
)
def test_derive_status(approved_at, declined_at, expires_at, expected) -> None:
    assert derive_status(approved_at, declined_at, expires_at, now=NOW) == expected
