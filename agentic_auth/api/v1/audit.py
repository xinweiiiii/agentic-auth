"""``/v1/audit`` — the read-only audit plane.

Every route requires an audit-reader bearer (the dedicated reader token or the admin token).
No route here writes: audit rows are created only by the decision path, and the database
refuses to change them afterwards.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Query

from agentic_auth.api.deps import AuditReaderDep, PaginationDep, SessionDep
from agentic_auth.api.service_deps import ChainQueryServiceDep
from agentic_auth.schemas.audit import AuditDecisionPage, AuditFeedPage, AuditSummary, ChainRead
from agentic_auth.services.decision_history import feed_page, history_page, summary_for

router = APIRouter(prefix="/v1/audit", tags=["audit"], dependencies=[AuditReaderDep])

# Filters are accepted as strings and validated together in the service, so a bad value
# and a bad combination produce the same error shape.
OptionalQuery = Annotated[str | None, Query()]


@router.get("/actions/{action_id}/chain", response_model=ChainRead)
async def get_chain(
    action_id: uuid.UUID, db: SessionDep, chains: ChainQueryServiceDep
) -> ChainRead:
    """The full delegation chain for one recorded action, back to the consenting human."""
    return await chains.get(db, action_id)


@router.get("/decisions/feed", response_model=AuditFeedPage)
async def decisions_feed(
    db: SessionDep,
    after: OptionalQuery = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    session_id: OptionalQuery = None,
    agent: OptionalQuery = None,
    outcome: OptionalQuery = None,
    deny_reason: OptionalQuery = None,
    enforced: OptionalQuery = None,
    target_kind: OptionalQuery = None,
    since: OptionalQuery = None,
    until: OptionalQuery = None,
    taint: OptionalQuery = None,
    privileged: OptionalQuery = None,
    target: OptionalQuery = None,
    data_class: OptionalQuery = None,
    policy_version: OptionalQuery = None,
) -> AuditFeedPage:
    """The decision log read forward, oldest first, without ever skipping a row.

    ``after`` is ``start`` (the default: the beginning of history), ``now`` (the current head,
    so the next call returns only what is new), or the ``next_after`` / ``feed_position`` from
    a previous read. A row appears only once every transaction older than it has finished, so
    resuming from the last position you saw never misses a row that committed late. Poll again
    when ``caught_up`` is true.
    """
    return await feed_page(
        db,
        raw_filters={
            "session_id": session_id,
            "agent": agent,
            "outcome": outcome,
            "deny_reason": deny_reason,
            "enforced": enforced,
            "target_kind": target_kind,
            "since": since,
            "until": until,
            "taint": taint,
            "privileged": privileged,
            "target": target,
            "data_class": data_class,
            "policy_version": policy_version,
        },
        after=after,
        limit=limit,
    )


@router.get("/decisions", response_model=AuditDecisionPage)
async def list_decisions(
    db: SessionDep,
    pagination: PaginationDep,
    session_id: OptionalQuery = None,
    agent: OptionalQuery = None,
    outcome: OptionalQuery = None,
    deny_reason: OptionalQuery = None,
    enforced: OptionalQuery = None,
    target_kind: OptionalQuery = None,
    since: OptionalQuery = None,
    until: OptionalQuery = None,
    taint: OptionalQuery = None,
    privileged: OptionalQuery = None,
    target: OptionalQuery = None,
    data_class: OptionalQuery = None,
    policy_version: OptionalQuery = None,
) -> AuditDecisionPage:
    """Filtered decision history, newest first, stable under concurrent appends."""
    return await history_page(
        db,
        raw_filters={
            "session_id": session_id,
            "agent": agent,
            "outcome": outcome,
            "deny_reason": deny_reason,
            "enforced": enforced,
            "target_kind": target_kind,
            "since": since,
            "until": until,
            "taint": taint,
            "privileged": privileged,
            "target": target,
            "data_class": data_class,
            "policy_version": policy_version,
        },
        limit=pagination.limit,
        cursor=pagination.cursor,
    )


@router.get("/summary", response_model=AuditSummary)
async def summary(
    db: SessionDep, since: OptionalQuery = None, until: OptionalQuery = None
) -> AuditSummary:
    """How many decisions, how many denials, and denials by reason, for ``since <= ts < until``
    (at most 90 days). Counted by the database, not by paging through rows."""
    return await summary_for(db, since=since, until=until)
