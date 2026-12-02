"""Append-only persistence for ``manifests``.

Version numbers are server-assigned, monotonic per agent, and gap-free. The repository
exposes no update or delete.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import func, select, tuple_, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from agentic_auth.models import Manifest
from agentic_auth.models.manifest import PROPOSAL_STATUSES, STATUS_DECLINED, STATUS_PROPOSED


async def _next_version(session: AsyncSession, agent_id: uuid.UUID) -> int:
    current = (
        await session.execute(
            select(func.max(Manifest.version)).where(Manifest.agent_id == agent_id)
        )
    ).scalar_one()
    return (current or 0) + 1


async def append_version(
    session: AsyncSession,
    *,
    agent_id: uuid.UUID,
    doc: dict[str, Any],
    status: str,
    attested_by: str,
    override_reason: str | None,
    max_retries: int = 5,
) -> Manifest:
    """Insert the next version for an agent, retrying on a lost race for the number."""
    if not attested_by or not attested_by.strip():
        raise ValueError("attested_by must not be empty")

    for _ in range(max_retries):
        version = await _next_version(session, agent_id)
        manifest = Manifest(
            agent_id=agent_id,
            version=version,
            doc=doc,
            status=status,
            attested_by=attested_by,
            override_reason=override_reason,
        )
        try:
            async with session.begin_nested():
                session.add(manifest)
                await session.flush()
            return manifest
        except IntegrityError:
            # Lost the race for this version number; recompute and retry.
            continue
    raise RuntimeError("could not assign a manifest version after retries")


async def get_version(session: AsyncSession, agent_id: uuid.UUID, version: int) -> Manifest | None:
    return (
        await session.execute(
            select(Manifest).where(Manifest.agent_id == agent_id, Manifest.version == version)
        )
    ).scalar_one_or_none()


async def get_latest(session: AsyncSession, agent_id: uuid.UUID) -> Manifest | None:
    """The agent's newest manifest row. A declined proposal (0.5.0) is skipped: it never
    became the agent's manifest and must not look like the latest one."""
    return (
        await session.execute(
            select(Manifest)
            .where(Manifest.agent_id == agent_id, Manifest.status != STATUS_DECLINED)
            .order_by(Manifest.version.desc())
            .limit(1)
        )
    ).scalar_one_or_none()


async def list_versions(session: AsyncSession, agent_id: uuid.UUID) -> list[Manifest]:
    return list(
        (
            await session.execute(
                select(Manifest).where(Manifest.agent_id == agent_id).order_by(Manifest.version)
            )
        )
        .scalars()
        .all()
    )


async def latest_resolvable(session: AsyncSession, agent_id: uuid.UUID) -> Manifest | None:
    """The newest manifest that may take part in a decision — never a proposal.

    ``get_latest`` deliberately still returns a ``proposed`` row, because the proposal
    endpoints need to read it. Anything on a decision path calls this instead.
    """
    return (
        await session.execute(
            select(Manifest)
            .where(Manifest.agent_id == agent_id, Manifest.status.not_in(PROPOSAL_STATUSES))
            .order_by(Manifest.version.desc())
            .limit(1)
        )
    ).scalar_one_or_none()


async def proposed_for(session: AsyncSession, agent_id: uuid.UUID) -> Manifest | None:
    """The agent's outstanding proposal, if any. At most one is ever open, because a
    ratification flips the row out of ``proposed`` and only one run may be in flight."""
    return (
        await session.execute(
            select(Manifest)
            .where(Manifest.agent_id == agent_id, Manifest.status == STATUS_PROPOSED)
            .order_by(Manifest.version.desc())
            .limit(1)
        )
    ).scalar_one_or_none()


async def proposed_from_run(session: AsyncSession, run_id: uuid.UUID) -> Manifest | None:
    return (
        await session.execute(select(Manifest).where(Manifest.proposed_from_run_id == run_id))
    ).scalar_one_or_none()


async def decide_proposal(
    session: AsyncSession,
    *,
    run_id: uuid.UUID,
    agent_id: uuid.UUID,
    values: dict[str, Any],
) -> Manifest | None:
    """Move a pending proposal to its end state, atomically (feature 013, FR-018).

    One conditional ``UPDATE ... WHERE status = 'proposed' RETURNING``: two decisions that
    arrive together cannot both pass a check-then-write, because only one of them finds the
    row still pending. Returns the decided row, or ``None`` when it was no longer pending (or
    does not exist); the caller re-reads to say who decided it.
    """
    stmt = (
        update(Manifest)
        .where(
            Manifest.proposed_from_run_id == run_id,
            Manifest.agent_id == agent_id,
            Manifest.status == STATUS_PROPOSED,
        )
        .values(**values)
        .returning(Manifest)
        .execution_options(synchronize_session=False)
    )
    row = (await session.execute(stmt)).scalar_one_or_none()
    if row is not None:
        await session.refresh(row)
    return row


async def all_reconciled(session: AsyncSession) -> list[Manifest]:
    """Latest reconciled manifest for every agent (input to DAG compilation).

    **This is where a proposal stops.** The filter below already excludes
    ``status = 'proposed'``, so an observation-derived manifest never reaches the
    compiler, no ``compiled_policies`` row exists for it, and therefore
    ``SessionService.consent()`` raises before its insert and no session can pin it.
    Inertness is a property of this one predicate, so ``tests/unit/test_proposed_is_inert.py``
    asserts it explicitly rather than trusting that it stays true by accident.
    """
    sub = (
        select(Manifest.agent_id, func.max(Manifest.version).label("v"))
        .where(Manifest.status == "reconciled")
        .group_by(Manifest.agent_id)
        .subquery()
    )
    stmt = select(Manifest).join(
        sub, (Manifest.agent_id == sub.c.agent_id) & (Manifest.version == sub.c.v)
    )
    return list((await session.execute(stmt)).scalars().all())


PROPOSAL_FILTERS = {
    "proposed": Manifest.status == STATUS_PROPOSED,
    "ratified": Manifest.ratified_at.is_not(None),
    "rejected": Manifest.rejected_at.is_not(None),
}


async def list_proposals(
    session: AsyncSession,
    *,
    status: str,
    before: tuple[datetime, uuid.UUID] | None,
    limit: int,
) -> list[tuple[Manifest, str]]:
    """Cold-start proposals across every agent, newest first, keyset on ``(created_at, id)``
    (feature 013, OSS-5). ``status`` is ``proposed``, ``ratified``, ``rejected`` or ``any``.
    Hand-written manifests (no run) never appear. Returns ``limit + 1`` rows at most so the
    caller can tell whether there is another page."""
    from agentic_auth.models import Agent

    stmt = (
        select(Manifest, Agent.name)
        .join(Agent, Agent.id == Manifest.agent_id)
        .where(Manifest.proposed_from_run_id.is_not(None))
        .order_by(Manifest.created_at.desc(), Manifest.id.desc())
        .limit(limit + 1)
    )
    if status != "any":
        stmt = stmt.where(PROPOSAL_FILTERS[status])
    if before is not None:
        stmt = stmt.where(tuple_(Manifest.created_at, Manifest.id) < tuple_(*before))
    return [(row, name) for row, name in (await session.execute(stmt)).all()]
