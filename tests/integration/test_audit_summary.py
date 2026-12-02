"""Decision and denial counts for a window (feature 013, OSS-7, US5)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text

from tests.fixtures.audit_rows import insert_decision
from tests.fixtures.bank import BANK_ASSISTANT, bank_docs
from tests.fixtures.hops import consent_session, register_agents

SUMMARY = "/v1/audit/summary"
NOW = datetime.now(UTC).replace(microsecond=0)


@pytest.fixture
async def seeded(client, admin_headers, _sessionmaker, flags):
    flags(audit_read_token="reader")
    await register_agents(client, admin_headers, bank_docs())
    sid = (await consent_session(client, admin_headers, BANK_ASSISTANT))["session_id"]
    async with _sessionmaker() as db:
        for minutes, outcome, reason in [
            (10, "allow", None),
            (20, "deny", "OUT_OF_SCOPE"),
            (30, "deny", "OUT_OF_SCOPE"),
            (40, "deny", "TAINTED_INTO_PRIVILEGED"),
            (60 * 30, "deny", "OUT_OF_SCOPE"),
        ]:
            await insert_decision(
                db, sid, ts=NOW - timedelta(minutes=minutes), outcome=outcome, deny_reason=reason
            )
        await db.commit()


def _window(hours: float) -> dict[str, str]:
    return {"since": (NOW - timedelta(hours=hours)).isoformat(), "until": NOW.isoformat()}


async def test_counts_the_window_only(client, admin_headers, seeded, db_session) -> None:
    body = (await client.get(SUMMARY, headers=admin_headers, params=_window(24))).json()
    assert body["decisions"] == 4 and body["denials"] == 3
    assert body["by_deny_reason"] == {"OUT_OF_SCOPE": 2, "TAINTED_INTO_PRIVILEGED": 1}
    exact = await db_session.scalar(
        text("SELECT count(*) FROM audit_decisions WHERE ts >= :s AND ts < :u"),
        {"s": NOW - timedelta(hours=24), "u": NOW},
    )
    assert body["decisions"] == exact
    assert body["since"] and body["until"]


async def test_an_empty_window_is_zeros(client, admin_headers, seeded) -> None:
    params = {
        "since": (NOW + timedelta(days=1)).isoformat(),
        "until": (NOW + timedelta(days=2)).isoformat(),
    }
    body = (await client.get(SUMMARY, headers=admin_headers, params=params)).json()
    assert (body["decisions"], body["denials"], body["by_deny_reason"]) == (0, 0, {})


@pytest.mark.parametrize(
    "params",
    [
        {},
        {"since": NOW.isoformat()},
        {"since": NOW.isoformat(), "until": NOW.isoformat()},
        {"since": NOW.isoformat(), "until": (NOW - timedelta(hours=1)).isoformat()},
        {"since": (NOW - timedelta(days=91)).isoformat(), "until": NOW.isoformat()},
        {"since": "yesterday", "until": NOW.isoformat()},
    ],
)
async def test_invalid_windows_are_422(client, admin_headers, seeded, params) -> None:
    r = await client.get(SUMMARY, headers=admin_headers, params=params)
    assert r.status_code == 422, (params, r.text)


async def test_access(client, seeded) -> None:
    assert (await client.get(SUMMARY, params=_window(1))).status_code == 401
    ok = await client.get(SUMMARY, headers={"Authorization": "Bearer reader"}, params=_window(1))
    assert ok.status_code == 200
