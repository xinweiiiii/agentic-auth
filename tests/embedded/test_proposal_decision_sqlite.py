"""One decision per proposal on SQLite too, the embedded store's database (feature 013).

The conditional ``UPDATE ... WHERE status = 'proposed' RETURNING`` that makes a proposal
decision atomic must behave the same on SQLite as on PostgreSQL.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from agentic_auth.models import Agent, Base, Manifest, SandboxRun
from agentic_auth.repositories import manifests as manifests_repo


@pytest.fixture
async def db(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'store.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    yield maker
    await engine.dispose()


async def _proposal(maker) -> tuple[uuid.UUID, uuid.UUID]:
    async with maker() as s:
        agent = Agent(name="sqlite-agent", status="registered")
        s.add(agent)
        await s.flush()
        now = datetime.now(UTC)
        run = SandboxRun(
            agent_id=agent.id,
            scope="observe",
            started_at=now - timedelta(minutes=1),
            deadline_at=now,
        )
        s.add(run)
        await s.flush()
        s.add(
            Manifest(
                agent_id=agent.id,
                version=1,
                doc={"spec": {}},
                status="proposed",
                attested_by="sandbox",
                proposed_from_run_id=run.id,
            )
        )
        await s.commit()
        return agent.id, run.id


async def test_the_second_decision_finds_nothing_pending(db) -> None:
    agent_id, run_id = await _proposal(db)
    now = datetime.now(UTC)
    async with db() as s:
        first = await manifests_repo.decide_proposal(
            s,
            run_id=run_id,
            agent_id=agent_id,
            values={
                "status": "declined",
                "rejected_by": "admin",
                "rejected_at": now,
                "decision_note": "no",
            },
        )
        await s.commit()
    assert first is not None and first.status == "declined"
    async with db() as s:
        second = await manifests_repo.decide_proposal(
            s,
            run_id=run_id,
            agent_id=agent_id,
            values={"status": "reconciled", "ratified_by": "admin", "ratified_at": now},
        )
        assert second is None
        assert await manifests_repo.get_latest(s, agent_id) is None
