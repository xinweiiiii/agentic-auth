"""Append-only persistence for ``audit_decisions``.

Append and read only. There is deliberately no update or delete function in this module —
and if one were added, the database would refuse to run it
(``agentic_auth/models/audit_decision.py``).

``append`` takes every chain field explicitly, with no defaults: a row that silently claimed
a chain state nobody computed would be exactly the kind of record this table exists to rule
out. :class:`agentic_auth.services.audit.AuditService` is its only caller.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from sqlalchemy import Select, func, select, text, tuple_
from sqlalchemy.ext.asyncio import AsyncSession as DbSession

from agentic_auth.models import AuditDecision
from agentic_auth.models.audit_decision import target_kind_of
from agentic_auth.schemas.audit import AuditDecisionFilter
from agentic_auth.services.audit_feed import START, FeedPosition


async def append(
    db: DbSession,
    *,
    action_id: uuid.UUID,
    ts: datetime,
    session_id: uuid.UUID,
    caller: str,
    target: str,
    data_class: str,
    hop: int,
    outcome: str,
    deny_reason: str | None,
    recoverable: bool,
    enforced: bool,
    taint: str | None,
    taint_source: str | None,
    privileged: bool,
    policy_version: int,
    act_chain: list[Any],
    acting_agent: str | None,
    subject_jti: str | None,
    parent_action_id: uuid.UUID | None,
    chain: list[dict[str, Any]] | None,
    chain_complete: bool,
    chain_break: str | None,
    guarantee_level: str | None = None,
    deployment: str = "server",
    step_up_ref: uuid.UUID | None = None,
    principal_source: str | None = None,
    client_id: str | None = None,
) -> AuditDecision:
    row = AuditDecision(
        id=action_id,
        ts=ts,
        session_id=session_id,
        caller=caller,
        acting_agent=acting_agent,
        target=target,
        target_kind=target_kind_of(target),
        data_class=data_class,
        hop=hop,
        outcome=outcome,
        deny_reason=deny_reason,
        recoverable=recoverable,
        enforced=enforced,
        taint=taint,
        taint_source=taint_source,
        privileged=privileged,
        policy_version=policy_version,
        act_chain=act_chain,
        subject_jti=subject_jti,
        guarantee_level=guarantee_level,
        deployment=deployment,
        step_up_ref=step_up_ref,
        principal_source=principal_source,
        client_id=client_id,
        parent_action_id=parent_action_id,
        chain=chain,
        chain_complete=chain_complete,
        chain_break=chain_break,
    )
    db.add(row)
    await db.flush()
    return row


async def get(db: DbSession, action_id: uuid.UUID) -> AuditDecision | None:
    return await db.get(AuditDecision, action_id)


async def get_committed_allow(db: DbSession, action_id: uuid.UUID) -> AuditDecision | None:
    """The row a token exchange spends.

    Called from the exchange's own request, whose session can only see committed rows — so
    a decision whose commit never landed is simply not found here. The caller distinguishes
    "not found" from "found, but a deny".
    """
    return await db.get(AuditDecision, action_id)


def filtered(stmt: Select[Any], filters: AuditDecisionFilter) -> Select[Any]:
    """Every filter the decision history accepts, in one place, so the newest-first listing
    and the forward feed can never disagree about what a filter means."""
    if filters.session_id is not None:
        stmt = stmt.where(AuditDecision.session_id == filters.session_id)
    if filters.agent is not None:
        stmt = stmt.where(AuditDecision.acting_agent == filters.agent)
    if filters.outcome is not None:
        stmt = stmt.where(AuditDecision.outcome == filters.outcome)
    if filters.deny_reason is not None:
        stmt = stmt.where(AuditDecision.deny_reason == filters.deny_reason.value)
    if filters.enforced is not None:
        stmt = stmt.where(AuditDecision.enforced == filters.enforced)
    if filters.target_kind is not None:
        stmt = stmt.where(AuditDecision.target_kind == filters.target_kind)
    if filters.since is not None:
        stmt = stmt.where(AuditDecision.ts >= filters.since)
    if filters.until is not None:
        stmt = stmt.where(AuditDecision.ts <= filters.until)
    if filters.taint is not None:
        stmt = stmt.where(AuditDecision.taint == filters.taint)
    if filters.privileged is not None:
        stmt = stmt.where(AuditDecision.privileged == filters.privileged)
    if filters.target is not None:
        stmt = stmt.where(AuditDecision.target == filters.target)
    if filters.data_class is not None:
        stmt = stmt.where(AuditDecision.data_class == filters.data_class)
    if filters.policy_version is not None:
        stmt = stmt.where(AuditDecision.policy_version == filters.policy_version)
    return stmt


async def list_page(
    db: DbSession,
    *,
    filters: AuditDecisionFilter,
    limit: int,
    position: tuple[int, int] | None,
) -> tuple[list[AuditDecision], bool, int | None]:
    """One page, newest first, by insertion sequence. Returns ``(rows, has_more, hwm)``.

    ``position`` is ``(before, hwm)`` from a cursor, or ``None`` for the first page, which
    fixes the high-water mark. Ordering by ``seq`` rather than ``ts`` matters: ``ts`` is
    taken before commit, so commit order and ``ts`` order can disagree, and a keyset on
    ``ts`` can skip a row that commits late.
    """
    if position is None:
        hwm = await db.scalar(select(func.max(AuditDecision.seq)))
        if hwm is None:
            return [], False, None
        before = hwm + 1
    else:
        before, hwm = position

    stmt = (
        select(AuditDecision)
        .where(AuditDecision.seq <= hwm, AuditDecision.seq < before)
        .order_by(AuditDecision.seq.desc())
        .limit(limit + 1)
    )
    stmt = filtered(stmt, filters)

    rows = list((await db.execute(stmt)).scalars().all())
    return rows[:limit], len(rows) > limit, hwm


async def feed_page(
    db: DbSession,
    *,
    filters: AuditDecisionFilter,
    after: FeedPosition | Literal["now"],
    limit: int,
) -> tuple[list[AuditDecision], FeedPosition, bool]:
    """The rows after ``after`` in feed order, ``(txid, seq)``. Returns ``(rows, next_after,
    caught_up)`` (feature 013, OSS-3).

    On PostgreSQL only rows whose writing transaction is older than the oldest one still in
    flight are eligible, read in the same statement as the rows. Every such transaction has
    finished, so a row that becomes visible later always sorts after every position returned
    here, and a reader can never skip one (agentic_auth/services/audit_feed.py). SQLite
    serialises writers, so every committed row is eligible there.
    """
    postgres = db.get_bind().dialect.name == "postgresql"
    eligible = []
    if postgres:
        eligible.append(
            AuditDecision.txid < text("pg_snapshot_xmin(pg_current_snapshot())::text::bigint")
        )

    if after == "now":
        head = (
            await db.execute(
                select(AuditDecision.txid, AuditDecision.seq)
                .where(*eligible)
                .order_by(AuditDecision.txid.desc(), AuditDecision.seq.desc())
                .limit(1)
            )
        ).first()
        return [], (FeedPosition(head[0], head[1]) if head else START), True

    stmt = (
        select(AuditDecision)
        .where(
            tuple_(AuditDecision.txid, AuditDecision.seq) > tuple_(after.txid, after.seq),
            *eligible,
        )
        .order_by(AuditDecision.txid, AuditDecision.seq)
        .limit(limit + 1)
    )
    rows = list((await db.execute(filtered(stmt, filters))).scalars().all())
    page = rows[:limit]
    next_after = FeedPosition(page[-1].txid, page[-1].seq) if page else after
    return page, next_after, len(rows) <= limit


async def summary(
    db: DbSession, *, since: datetime, until: datetime
) -> tuple[int, int, dict[str, int]]:
    """``(decisions, denials, denials by reason)`` for ``since <= ts < until`` (OSS-7). One
    grouped count, served from the covering index on ``ts`` (migration 0013)."""
    rows = (
        await db.execute(
            select(AuditDecision.outcome, AuditDecision.deny_reason, func.count())
            .where(AuditDecision.ts >= since, AuditDecision.ts < until)
            .group_by(AuditDecision.outcome, AuditDecision.deny_reason)
        )
    ).all()
    decisions = sum(n for _, _, n in rows)
    denials = sum(n for outcome, _, n in rows if outcome == "deny")
    by_reason = {reason: n for outcome, reason, n in rows if outcome == "deny" and reason}
    return decisions, denials, by_reason
