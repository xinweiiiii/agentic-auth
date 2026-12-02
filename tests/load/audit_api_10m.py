"""The 0.5.0 audit reads stay fast on a large log (feature 013, SC-004, SC-005).

    AGENTIC_AUTH_DATABASE_URL=postgresql+asyncpg://... \
        python -m tests.load.audit_api_10m --rows 10000000

Creates a throwaway database, migrates it to head (so the indexes are the ones a deployment
gets), seeds ``--rows`` audit decisions in SQL, then times, over repeated runs:

- the summary for a 24-hour window (target p95 < 2 s, SC-004), and checks it equals an exact
  count;
- the first filtered page newest-first by target, by data class and by policy version
  (target p95 < 2 s, SC-005);
- a forward feed page from the middle of history.

Exits non-zero when a target is missed. Prints the timings either way.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import statistics
import subprocess
import sys
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

ROOT = Path(__file__).resolve().parents[2]
TARGET_S = 2.0

SEED = """
INSERT INTO audit_decisions (
    id, ts, session_id, caller, acting_agent, target, target_kind, data_class, hop, outcome,
    deny_reason, recoverable, enforced, privileged, policy_version, act_chain, chain,
    chain_complete, deployment)
SELECT
    gen_random_uuid(),
    now() - (g * interval '1 second' * CAST(:spread AS double precision)),
    :session,
    'agent-' || (g % 50),
    'agent-' || (g % 50),
    'mcp://tool-' || (g % 200) || '/op',
    'tool',
    'class-' || (g % 40),
    1 + (g % 4),
    CASE WHEN g % 25 = 0 THEN 'deny' ELSE 'allow' END,
    CASE WHEN g % 25 = 0
        THEN (ARRAY['OUT_OF_SCOPE', 'EDGE_NOT_IN_DAG', 'TAINTED_INTO_PRIVILEGED'])[1 + g % 3]
    END,
    false, true, false,
    1 + (g % 60),
    '["user:load"]'::jsonb,
    '[]'::jsonb,
    true,
    'server'
FROM generate_series(CAST(:start AS bigint), CAST(:stop AS bigint)) AS g
"""


def _alembic(url: str) -> None:
    env = {**os.environ, "AGENTIC_AUTH_DATABASE_URL": url}
    subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=ROOT,
        env=env,
        check=True,
        capture_output=True,
    )


async def _timed(maker, fn, runs: int) -> list[float]:
    out = []
    for _ in range(runs):
        async with maker() as db:
            start = time.perf_counter()
            await fn(db)
            out.append(time.perf_counter() - start)
    return out


async def main(rows: int, runs: int) -> int:
    from agentic_auth.repositories import audit_decisions as repo
    from agentic_auth.schemas.audit import AuditDecisionFilter
    from agentic_auth.services.audit_feed import FeedPosition

    base = make_url(os.environ["AGENTIC_AUTH_DATABASE_URL"])
    name = f"aa_load_{uuid.uuid4().hex[:8]}"
    admin = create_async_engine(base, isolation_level="AUTOCOMMIT")
    async with admin.connect() as conn:
        await conn.execute(text(f'CREATE DATABASE "{name}"'))
    url = base.set(database=name).render_as_string(hide_password=False)
    failed = False
    try:
        _alembic(url)
        engine = create_async_engine(url)
        maker = async_sessionmaker(engine, expire_on_commit=False)
        session = uuid.uuid4()
        # Throwaway database: seed with foreign keys and triggers off (replica mode, needs a
        # superuser such as the compose stack's), so no policy or agent graph has to exist.
        async with engine.begin() as conn:
            await conn.execute(text("SET session_replication_role = replica"))
            await conn.execute(
                text(
                    "INSERT INTO sessions (id, scope, user_sub, policy_version, hop_budget, "
                    "expires_at, principal_source) VALUES (:i, 'load', 'user:load', 1, 4, "
                    "now() + interval '1 day', 'asserted')"
                ),
                {"i": session},
            )
        t0 = time.perf_counter()
        spread = 30 * 86400 / rows  # rows spread over 30 days
        batch = 1_000_000
        for start in range(1, rows + 1, batch):
            async with engine.begin() as conn:
                await conn.execute(text("SET session_replication_role = replica"))
                await conn.execute(
                    text(SEED),
                    {
                        "session": session,
                        "spread": spread,
                        "start": start,
                        "stop": min(rows, start + batch - 1),
                    },
                )
        async with engine.connect() as conn:
            await conn.execution_options(isolation_level="AUTOCOMMIT")
            # Non-parallel: parallel vacuum needs more /dev/shm than a default container has.
            await conn.execute(text("VACUUM (PARALLEL 0, ANALYZE) audit_decisions"))
        print(f"seeded {rows:,} rows in {time.perf_counter() - t0:.0f}s")

        now = datetime.now(UTC)

        async def summary(db):
            return await repo.summary(db, since=now - timedelta(hours=24), until=now)

        checks = {
            "summary 24h": summary,
            "filter target": lambda db: repo.list_page(
                db, filters=AuditDecisionFilter(target="mcp://tool-7/op"), limit=50, position=None
            ),
            "filter data_class": lambda db: repo.list_page(
                db, filters=AuditDecisionFilter(data_class="class-3"), limit=50, position=None
            ),
            "filter policy_version": lambda db: repo.list_page(
                db, filters=AuditDecisionFilter(policy_version=17), limit=50, position=None
            ),
            "feed page mid-history": lambda db: repo.feed_page(
                db, filters=AuditDecisionFilter(), after=FeedPosition(0, rows // 2), limit=200
            ),
        }
        for label, fn in checks.items():
            times = await _timed(maker, fn, runs)
            p95 = statistics.quantiles(times, n=20)[-1] if len(times) >= 2 else times[0]
            ok = p95 < TARGET_S
            failed |= not ok
            print(f"{label:24} p95={p95 * 1000:8.1f} ms  {'ok' if ok else 'SLOW'}")

        async with maker() as db:
            decisions, _, _ = await summary(db)
            exact = await db.scalar(
                text("SELECT count(*) FROM audit_decisions WHERE ts >= :s AND ts < :u"),
                {"s": now - timedelta(hours=24), "u": now},
            )
        print(f"summary equals exact count: {decisions == exact} ({decisions:,})")
        failed |= decisions != exact
        await engine.dispose()
    finally:
        async with admin.connect() as conn:
            await conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        await admin.dispose()
    return 1 if failed else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--rows", type=int, default=10_000_000)
    ap.add_argument("--runs", type=int, default=20)
    a = ap.parse_args()
    raise SystemExit(asyncio.run(main(a.rows, a.runs)))
