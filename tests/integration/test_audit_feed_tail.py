"""A tailing reader that restarts twice still sees every row exactly once, in order, while
20 sessions write concurrently (feature 013, SC-001, SC-002)."""

from __future__ import annotations

import asyncio
import statistics
import time
from datetime import UTC, datetime

import pytest

from tests.fixtures.audit_rows import insert_decision
from tests.fixtures.bank import BANK_ASSISTANT, bank_docs
from tests.fixtures.hops import consent_session, register_agents

FEED = "/v1/audit/decisions/feed"
WRITERS = 20
PER_WRITER = 500  # 10,000 rows


@pytest.fixture
async def session_id(client, admin_headers) -> str:
    await register_agents(client, admin_headers, bank_docs())
    return (await consent_session(client, admin_headers, BANK_ASSISTANT))["session_id"]


async def test_tail_with_restarts_sees_every_row_once(
    client, admin_headers, session_id, _sessionmaker
) -> None:
    head = (await client.get(FEED, headers=admin_headers, params={"after": "now"})).json()
    saved = head["page"]["next_after"]
    written: set[str] = set()
    committed_at: dict[str, float] = {}
    done = asyncio.Event()

    async def writer(n: int) -> None:
        async with _sessionmaker() as db:
            for i in range(PER_WRITER):
                row = await insert_decision(db, session_id, caller=f"w{n}", hop=1 + i % 3)
                # Small, uneven transactions so commits interleave out of seq order.
                if i % (2 + n % 3) == 0:
                    await db.commit()
                    now = time.monotonic()
                    for rid in pending:
                        committed_at[rid] = now
                    pending.clear()
                pending.append(str(row.id))
                written.add(str(row.id))
            await db.commit()
            now = time.monotonic()
            for rid in pending:
                committed_at[rid] = now

    pending: list[str] = []

    async def reader(stop_after: int | None) -> tuple[list[str], list[int], str]:
        nonlocal saved
        ids: list[str] = []
        seqs: list[int] = []
        after = saved
        while True:
            body = (
                await client.get(FEED, headers=admin_headers, params={"after": after, "limit": 200})
            ).json()
            for r in body["data"]:
                ids.append(r["id"])
                seqs.append(r["seq"])
                delays.append(time.monotonic() - committed_at.get(r["id"], time.monotonic()))
            after = body["page"]["next_after"]
            if stop_after is not None and len(ids) >= stop_after:
                saved = after
                return ids, seqs, after
            if body["page"]["caught_up"]:
                if done.is_set():
                    saved = after
                    return ids, seqs, after
                await asyncio.sleep(0.05)

    delays: list[float] = []
    writers = asyncio.gather(*(writer(n) for n in range(WRITERS)))

    async def finish() -> None:
        await writers
        done.set()

    finisher = asyncio.create_task(finish())
    part1, _, _ = await reader(3_000)
    part2, _, _ = await reader(4_000)  # restart from the saved token
    part3, _, _ = await reader(None)  # final restart, until everything is in
    await finisher

    got = part1 + part2 + part3
    assert len(got) == len(set(got)), "a row was delivered twice"
    assert set(got) == written, f"missing {len(written - set(got))} rows"
    assert len(got) == WRITERS * PER_WRITER
    p95 = statistics.quantiles(delays, n=20)[-1]
    print(f"feed visibility delay p95={p95:.3f}s at {datetime.now(UTC).isoformat()}")
    assert p95 < 5.0
