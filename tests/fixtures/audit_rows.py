"""Write audit rows directly, so a test controls exactly when each transaction commits."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from agentic_auth.repositories import audit_decisions as audit_repo


async def insert_decision(db: AsyncSession, session_id: uuid.UUID | str, **kw: Any) -> Any:
    values: dict[str, Any] = {
        "action_id": uuid.uuid4(),
        "ts": datetime.now(UTC),
        "session_id": uuid.UUID(str(session_id)),
        "caller": "orchestrator",
        "target": "mcp://kb.internal/search",
        "data_class": "kb.public",
        "hop": 1,
        "outcome": "allow",
        "deny_reason": None,
        "recoverable": False,
        "enforced": True,
        "taint": None,
        "taint_source": None,
        "privileged": False,
        "policy_version": 1,
        "act_chain": ["user:alice", "orchestrator"],
        "acting_agent": "orchestrator",
        "subject_jti": None,
        "parent_action_id": None,
        "chain": None,
        "chain_complete": True,
        "chain_break": None,
    }
    values.update(kw)
    return await audit_repo.append(db, **values)
