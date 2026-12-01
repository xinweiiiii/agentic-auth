"""``step_up_challenges`` — one append-only row per raised step-up challenge (0.5.0).

Exists so operators can see which challenges are waiting, answered or expired
(``GET /v1/consent/step-up``) without ever touching the challenge itself. The challenge id is
the secret that completes a challenge; it lives only in Redis and with the human. This table
holds the public facts about it, and ``challenge_hash`` (SHA-256 of the id, the same value
``step_up_grants`` keeps) only to join the answer. Neither the id nor the hash is ever
returned by the API.

Status is derived on read, never stored: approved or declined from the grant with the same
hash, else expired once ``expires_at`` has passed, else pending.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import ForeignKey, Index, Integer, String, func
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import Uuid

from agentic_auth.models import Base, UUIDPrimaryKey
from agentic_auth.models.types import TZDateTime, install_append_only

# Duplicated, frozen, in migrations/versions/0012_step_up_challenges.py.
# tests/unit/test_audit_ddl.py fails if the two drift apart.
STEP_UP_CHALLENGES_APPEND_ONLY_SQL = (
    """CREATE OR REPLACE FUNCTION step_up_challenges_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'step_up_challenges is append-only' USING ERRCODE = '55000';
END;
$$""",
    """CREATE TRIGGER step_up_challenges_no_update_delete
BEFORE UPDATE OR DELETE ON step_up_challenges
FOR EACH ROW EXECUTE FUNCTION step_up_challenges_append_only()""",
)

WRITER_GRANTS_SQL_0012 = ("GRANT SELECT, INSERT ON step_up_challenges TO agentic_auth_writer",)


class StepUpChallengeRecord(UUIDPrimaryKey, Base):
    __tablename__ = "step_up_challenges"
    __table_args__ = (Index("ix_step_up_challenges_created_at", "created_at"),)

    challenge_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    session_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("sessions.id"), nullable=False, index=True
    )
    blocked_action_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    blocked_hop: Mapped[int] = mapped_column(Integer, nullable=False)
    data_class: Mapped[str] = mapped_column(String(128), nullable=False)
    target: Mapped[str] = mapped_column(String(512), nullable=False)
    reason: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        TZDateTime, server_default=func.now(), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(TZDateTime, nullable=False)


install_append_only(StepUpChallengeRecord.__table__, STEP_UP_CHALLENGES_APPEND_ONLY_SQL)
