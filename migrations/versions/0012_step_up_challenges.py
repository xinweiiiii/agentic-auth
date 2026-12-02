"""Step-up challenges, recorded so they can be listed

Revision ID: 0012_step_up_challenges
Revises: 0011_proposal_reject

0.5.0. ``step_up_challenges`` holds one append-only row per raised challenge: its session,
refusal, requested data class, target, reason and lifetime, so ``GET /v1/consent/step-up`` can
say what is pending, answered or expired. The challenge id itself (the secret that completes
it) is never stored; ``challenge_hash`` joins the answer in ``step_up_grants``.

Append-only like ``step_up_grants``: a trigger refuses UPDATE and DELETE, and the runtime role
gets SELECT and INSERT only. Challenges raised before this migration were never recorded, so
they are not listed (their answers still are, from ``step_up_grants``).
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0012_step_up_challenges"
down_revision = "0011_proposal_reject"
branch_labels = None
depends_on = None

# Frozen copy of agentic_auth/models/step_up_challenge.py (tests/unit/test_audit_ddl.py).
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


def upgrade() -> None:
    op.create_table(
        "step_up_challenges",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("challenge_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("session_id", sa.Uuid(as_uuid=True), sa.ForeignKey("sessions.id"),
                  nullable=False),
        sa.Column("blocked_action_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("blocked_hop", sa.Integer(), nullable=False),
        sa.Column("data_class", sa.String(128), nullable=False),
        sa.Column("target", sa.String(512), nullable=False),
        sa.Column("reason", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(),
                  nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_step_up_challenges_created_at", "step_up_challenges", ["created_at"])
    op.create_index("ix_step_up_challenges_session_id", "step_up_challenges", ["session_id"])
    if op.get_bind().dialect.name == "postgresql":
        for statement in STEP_UP_CHALLENGES_APPEND_ONLY_SQL:
            op.execute(statement)
        # The runtime role exists since 0003.
        for statement in WRITER_GRANTS_SQL_0012:
            op.execute(statement)


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS step_up_challenges_no_update_delete ON step_up_challenges")
        op.execute("DROP FUNCTION IF EXISTS step_up_challenges_append_only()")
    op.drop_index("ix_step_up_challenges_session_id", table_name="step_up_challenges")
    op.drop_index("ix_step_up_challenges_created_at", table_name="step_up_challenges")
    op.drop_table("step_up_challenges")
