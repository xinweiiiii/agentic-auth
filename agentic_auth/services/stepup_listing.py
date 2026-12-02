"""Step-up challenges as operators may see them: status only, never the secret (OSS-5b)."""

from __future__ import annotations

import base64
import uuid
from datetime import UTC, datetime
from typing import Literal

from sqlalchemy.ext.asyncio import AsyncSession

from agentic_auth.errors import QueryValidationError
from agentic_auth.repositories import step_up_challenges as repo
from agentic_auth.schemas.stepup import (
    StepUpChallengeListItem,
    StepUpListPage,
    StepUpListPageInfo,
)

Status = Literal["pending", "approved", "declined", "expired"]


def derive_status(
    approved_at: datetime | None,
    declined_at: datetime | None,
    expires_at: datetime | None,
    *,
    now: datetime,
) -> Status:
    """The rule the listing query applies in SQL, stated once in Python so it can be tested on
    its own. An answer wins over the clock: a challenge answered before its deadline stays
    answered after the deadline passes."""
    if approved_at is not None:
        return "approved"
    if declined_at is not None:
        return "declined"
    if expires_at is not None and expires_at <= now:
        return "expired"
    return "pending"


def _encode(created_at: datetime, row_id: uuid.UUID) -> str:
    return base64.urlsafe_b64encode(f"{created_at.isoformat()}|{row_id}".encode()).decode()


def _decode(cursor: str) -> tuple[datetime, uuid.UUID]:
    try:
        stamp, row_id = base64.urlsafe_b64decode(cursor.encode()).decode().split("|")
        return datetime.fromisoformat(stamp), uuid.UUID(row_id)
    except (ValueError, UnicodeDecodeError) as exc:
        raise QueryValidationError(
            "invalid cursor", [{"loc": ["query", "cursor"], "msg": "cursor does not decode"}]
        ) from exc


async def page(
    db: AsyncSession,
    *,
    status: str,
    session_id: uuid.UUID | None,
    cursor: str | None,
    limit: int,
) -> StepUpListPage:
    rows = await repo.list_page(
        db,
        status=status,
        session_id=session_id,
        before=_decode(cursor) if cursor else None,
        limit=limit,
        now=datetime.now(UTC),
    )
    shown = rows[:limit]
    items = [
        StepUpChallengeListItem(
            id=r.id,
            session_id=r.session_id,
            blocked_action_id=r.blocked_action_id,
            blocked_hop=r.blocked_hop,
            requested_scope=r.data_class,
            target=r.target,
            reason=r.reason,
            status=r.status,
            created_at=r.created_at,
            expires_at=r.expires_at,
            decided_by=r.decided_by,
            decided_at=r.decided_at,
        )
        for r in shown
    ]
    more = len(rows) > limit
    next_cursor = _encode(shown[-1].created_at, shown[-1].id) if more and shown else None
    return StepUpListPage(data=items, page=StepUpListPageInfo(next_cursor=next_cursor, limit=limit))
