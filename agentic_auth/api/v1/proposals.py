"""``GET /v1/proposed-manifests`` — every cold-start proposal across agents (0.5.0, OSS-5).

Read-only, so the audit-reader token is enough: reviewing the queue should not need the
credential that decides it.
"""

from __future__ import annotations

import base64
import uuid
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Query

from agentic_auth.api.deps import AuditReaderDep, SessionDep
from agentic_auth.api.v1.sandbox import _require_enabled, proposal_status
from agentic_auth.errors import QueryValidationError
from agentic_auth.repositories import manifests as manifests_repo
from agentic_auth.schemas.sandbox import ProposalListItem, ProposalPage, ProposalPageInfo

router = APIRouter(prefix="/v1", tags=["cold-start"], dependencies=[AuditReaderDep])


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


@router.get("/proposed-manifests", response_model=ProposalPage)
async def list_proposals(
    db: SessionDep,
    status: Annotated[Literal["proposed", "ratified", "rejected", "any"], Query()] = "proposed",
    cursor: Annotated[str | None, Query(max_length=256)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> ProposalPage:
    """Cold-start proposals across every agent, newest first. ``status`` defaults to the ones
    still waiting for a decision."""
    _require_enabled()
    rows = await manifests_repo.list_proposals(
        db, status=status, before=_decode(cursor) if cursor else None, limit=limit
    )
    page = rows[:limit]
    items = []
    for row, agent_name in page:
        rejected = row.rejected_at is not None
        items.append(
            ProposalListItem(
                manifest_id=row.id,
                agent_id=row.agent_id,
                agent_name=agent_name,
                run_id=row.proposed_from_run_id,
                version=row.version,
                status=proposal_status(row),
                covers_no_behaviour=bool(
                    (row.doc.get("x-proposal") or {}).get("covers_no_behaviour", False)
                ),
                created_at=row.created_at,
                decided_by=row.rejected_by if rejected else row.ratified_by,
                decided_by_subject=(
                    row.rejected_by_subject if rejected else row.ratified_by_subject
                ),
                decided_at=row.rejected_at if rejected else row.ratified_at,
                note=row.decision_note,
            )
        )
    more = len(rows) > limit
    next_cursor = _encode(page[-1][0].created_at, page[-1][0].id) if more and page else None
    return ProposalPage(data=items, page=ProposalPageInfo(next_cursor=next_cursor, limit=limit))
