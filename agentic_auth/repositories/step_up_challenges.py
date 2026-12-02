"""``step_up_challenges`` reads and the one write (feature 013, OSS-5b)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import Select, and_, case, exists, func, literal, null, select, tuple_, union_all
from sqlalchemy.ext.asyncio import AsyncSession

from agentic_auth.models import StepUpChallengeRecord, StepUpGrant


async def insert(db: AsyncSession, row: StepUpChallengeRecord) -> None:
    db.add(row)
    await db.flush()


def _listing(now: datetime) -> Any:
    c, g = StepUpChallengeRecord, StepUpGrant
    status = case(
        (g.approved_at.is_not(None), literal("approved")),
        (g.declined_at.is_not(None), literal("declined")),
        (c.expires_at <= now, literal("expired")),
        else_=literal("pending"),
    )
    raised: Select[Any] = select(
        c.id.label("id"),
        c.session_id.label("session_id"),
        c.blocked_action_id.label("blocked_action_id"),
        c.blocked_hop.label("blocked_hop"),
        c.data_class.label("data_class"),
        c.target.label("target"),
        c.reason.label("reason"),
        status.label("status"),
        c.created_at.label("created_at"),
        c.expires_at.label("expires_at"),
        g.approved_by.label("decided_by"),
        func.coalesce(g.approved_at, g.declined_at).label("decided_at"),
    ).select_from(c.__table__.outerjoin(g.__table__, g.challenge_hash == c.challenge_hash))
    # Answers to challenges raised before 0.5.0, which have a grant but no challenge row.
    legacy: Select[Any] = select(
        g.id,
        g.session_id,
        g.blocked_action_id,
        null(),
        g.data_class,
        g.target,
        null(),
        case((g.approved_at.is_not(None), literal("approved")), else_=literal("declined")),
        g.created_at,
        null(),
        g.approved_by,
        func.coalesce(g.approved_at, g.declined_at),
    ).where(~exists().where(c.challenge_hash == g.challenge_hash))
    return union_all(raised, legacy).subquery("challenges")


async def list_page(
    db: AsyncSession,
    *,
    status: str,
    session_id: uuid.UUID | None,
    before: tuple[datetime, uuid.UUID] | None,
    limit: int,
    now: datetime,
) -> list[Any]:
    """Newest first, keyset on ``(created_at, id)``. Returns at most ``limit + 1`` rows."""
    q = _listing(now)
    conditions = []
    if status != "any":
        conditions.append(q.c.status == status)
    if session_id is not None:
        conditions.append(q.c.session_id == session_id)
    if before is not None:
        conditions.append(tuple_(q.c.created_at, q.c.id) < tuple_(*before))
    stmt = (
        select(q)
        .where(and_(True, *conditions))
        .order_by(q.c.created_at.desc(), q.c.id.desc())
        .limit(limit + 1)
    )
    return list((await db.execute(stmt)).all())
