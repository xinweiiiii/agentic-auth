"""The feed never skips a row whose transaction commits late (feature 013, FR-011, SC-001).

``seq`` is assigned at insert, so two writers can commit in the opposite order to their
``seq``. A reader that moved past the higher one would never see the lower one. These tests
hold one transaction open on its own connection and check the feed waits for it.
"""

from __future__ import annotations

import pytest

from tests.fixtures.audit_rows import insert_decision
from tests.fixtures.bank import BANK_ASSISTANT, bank_docs
from tests.fixtures.hops import consent_session, register_agents

FEED = "/v1/audit/decisions/feed"


@pytest.fixture
async def session_id(client, admin_headers) -> str:
    await register_agents(client, admin_headers, bank_docs())
    return (await consent_session(client, admin_headers, BANK_ASSISTANT))["session_id"]


async def _ids(client, admin_headers, after="start") -> tuple[list[str], str]:
    body = (await client.get(FEED, headers=admin_headers, params={"after": after})).json()
    return [r["id"] for r in body["data"]], body["page"]["next_after"]


async def test_a_late_commit_is_delivered_not_skipped(
    client, admin_headers, session_id, _sessionmaker
) -> None:
    _, start = await _ids(client, admin_headers, "now")
    async with _sessionmaker() as a, _sessionmaker() as b:
        first = await insert_decision(a, session_id)  # lower seq, stays open
        second = await insert_decision(b, session_id)  # higher seq
        await b.commit()
        assert second.seq > first.seq

        seen, after = await _ids(client, admin_headers, start)
        assert str(second.id) not in seen, "served a row while an older writer was in flight"
        assert str(first.id) not in seen

        await a.commit()

    seen, _ = await _ids(client, admin_headers, after)
    assert seen == [str(first.id), str(second.id)]


async def test_a_rolled_back_writer_releases_the_feed(
    client, admin_headers, session_id, _sessionmaker
) -> None:
    _, start = await _ids(client, admin_headers, "now")
    async with _sessionmaker() as a, _sessionmaker() as b:
        await insert_decision(a, session_id)
        kept = await insert_decision(b, session_id)
        await b.commit()
        assert (await _ids(client, admin_headers, start))[0] == []
        await a.rollback()
    seen, _ = await _ids(client, admin_headers, start)
    assert seen == [str(kept.id)]


async def test_each_row_is_delivered_once_across_pages(
    client, admin_headers, session_id, _sessionmaker
) -> None:
    _, after = await _ids(client, admin_headers, "now")
    written = []
    async with _sessionmaker() as db:
        for _ in range(7):
            written.append(str((await insert_decision(db, session_id)).id))
        await db.commit()
    got: list[str] = []
    for _ in range(10):
        body = (
            await client.get(FEED, headers=admin_headers, params={"after": after, "limit": 3})
        ).json()
        got += [r["id"] for r in body["data"]]
        after = body["page"]["next_after"]
        if body["page"]["caught_up"]:
            break
    assert got == written
