"""The decision history — "show me the pattern", where the chain query is "explain this one".

Query parameters arrive as raw strings and are validated here as one model, so every
invalid filter — including one that is only invalid in combination, like ``since`` after
``until`` — comes back as the same ``422 validation_error`` naming the parameter.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from agentic_auth.errors import QueryValidationError
from agentic_auth.repositories import audit_decisions as audit_repo
from agentic_auth.repositories import transaction_tokens as txn_repo
from agentic_auth.schemas.audit import (
    AuditDecisionFilter,
    AuditDecisionListItem,
    AuditDecisionPage,
    AuditFeedPage,
    AuditFeedPageInfo,
    AuditPageInfo,
    AuditSummary,
    AuditSummaryQuery,
    TransactionFingerprint,
)
from agentic_auth.services.audit_cursor import decode_cursor, encode_cursor
from agentic_auth.services.audit_feed import parse_after, position_of


def parse_filters(raw: Mapping[str, str | None]) -> AuditDecisionFilter:
    try:
        return AuditDecisionFilter.model_validate({k: v for k, v in raw.items() if v is not None})
    except ValidationError as exc:
        fields = [
            {
                # A cross-field failure has no location of its own; it is about the range.
                "loc": ["query", str(error["loc"][0]) if error["loc"] else "since"],
                "msg": error["msg"],
            }
            for error in exc.errors()
        ]
        raise QueryValidationError("invalid decision history filter", fields) from exc


async def list_items(db: AsyncSession, rows: list[Any]) -> list[AuditDecisionListItem]:
    """Rows as the API shows them: with the transaction fingerprint for privileged allows
    (Phase 4) and the row's feed position (0.5.0)."""
    fingerprints = await txn_repo.get_by_actions(db, [r.id for r in rows if r.privileged])
    items = []
    for row in rows:
        update: dict[str, Any] = {"feed_position": position_of(row.txid, row.seq).encode()}
        txn = fingerprints.get(row.id)
        if txn is not None:
            update["transaction"] = TransactionFingerprint.model_validate(txn)
        items.append(AuditDecisionListItem.model_validate(row).model_copy(update=update))
    return items


async def feed_page(
    db: AsyncSession,
    *,
    raw_filters: Mapping[str, str | None],
    after: str | None,
    limit: int,
) -> AuditFeedPage:
    """``GET /v1/audit/decisions/feed``: the audit log read forward, gap-free (OSS-3)."""
    filters = parse_filters(raw_filters)
    position = parse_after(after)
    rows, next_after, caught_up = await audit_repo.feed_page(
        db, filters=filters, after=position, limit=limit
    )
    return AuditFeedPage(
        data=await list_items(db, rows),
        page=AuditFeedPageInfo(limit=limit, next_after=next_after.encode(), caught_up=caught_up),
    )


async def history_page(
    db: AsyncSession,
    *,
    raw_filters: Mapping[str, str | None],
    limit: int,
    cursor: str | None,
) -> AuditDecisionPage:
    filters = parse_filters(raw_filters)
    position = decode_cursor(cursor) if cursor else None

    rows, has_more, hwm = await audit_repo.list_page(
        db, filters=filters, limit=limit, position=position
    )
    next_cursor = encode_cursor(rows[-1].seq, hwm) if has_more and rows and hwm else None
    # Phase 4: the transaction fingerprint for any privileged allow on this page.
    items = await list_items(db, rows)
    return AuditDecisionPage(
        data=items,
        page=AuditPageInfo(next_cursor=next_cursor, limit=limit, as_of_seq=hwm),
    )


async def summary_for(db: AsyncSession, *, since: str | None, until: str | None) -> AuditSummary:
    """``GET /v1/audit/summary`` (OSS-7). Validated like the history filters, so a bad window
    is the same ``422 validation_error`` naming the parameter."""
    try:
        window = AuditSummaryQuery.model_validate(
            {k: v for k, v in {"since": since, "until": until}.items() if v is not None}
        )
    except ValidationError as exc:
        fields = [
            {"loc": ["query", str(e["loc"][0]) if e["loc"] else "since"], "msg": e["msg"]}
            for e in exc.errors()
        ]
        raise QueryValidationError("invalid summary window", fields) from exc
    decisions, denials, by_reason = await audit_repo.summary(
        db, since=window.since, until=window.until
    )
    return AuditSummary(
        since=window.since,
        until=window.until,
        decisions=decisions,
        denials=denials,
        by_deny_reason=by_reason,
    )
