"""Rejecting a cold-start proposal

Revision ID: 0011_proposal_reject
Revises: 0010_audit_feed_txid

0.5.0. A proposal can be turned down as well as ratified.

- ``manifests.status`` gains ``declined``: a proposal an administrator rejected. A distinct
  value rather than ``rejected``, which already means "a hand-written manifest reconciliation
  refused" and is one of the statuses decision paths may resolve. A declined proposal governs
  nothing, ever, exactly like a pending one. The API shows it as ``rejected``.
- ``rejected_by``, ``rejected_by_subject``, ``rejected_at``: who turned it down, and when.
  ``decision_note`` (0009) holds why.
- A proposal is pending, ratified or declined; never both decided ways; a declined row is in
  ``declined`` status.
- ``ix_manifests_proposals``: lists proposals across agents, newest first, without scanning
  hand-written manifests.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0011_proposal_reject"
down_revision = "0010_audit_feed_txid"
branch_labels = None
depends_on = None

STATUS_OLD = "status IN ('reconciled', 'needs_review', 'rejected', 'proposed')"
STATUS_NEW = "status IN ('reconciled', 'needs_review', 'rejected', 'proposed', 'declined')"
PROPOSAL_OLD = "proposed_from_run_id IS NULL OR ratified_at IS NOT NULL OR status = 'proposed'"
PROPOSAL_NEW = (
    "proposed_from_run_id IS NULL OR status = 'proposed' OR ratified_at IS NOT NULL "
    "OR rejected_at IS NOT NULL"
)


def upgrade() -> None:
    op.add_column("manifests", sa.Column("rejected_by", sa.String(255), nullable=True))
    op.add_column("manifests", sa.Column("rejected_by_subject", sa.String(512), nullable=True))
    op.add_column("manifests", sa.Column("rejected_at", sa.DateTime(timezone=True), nullable=True))
    with op.batch_alter_table("manifests") as batch:
        batch.drop_constraint("ck_manifests_status", type_="check")
        batch.create_check_constraint("ck_manifests_status", STATUS_NEW)
        batch.drop_constraint("ck_manifests_proposal_pending_or_ratified", type_="check")
        batch.create_check_constraint("ck_manifests_proposal_pending_or_ratified", PROPOSAL_NEW)
        batch.create_check_constraint(
            "ck_manifests_rejecter_iff_rejected", "(rejected_by IS NULL) = (rejected_at IS NULL)"
        )
        batch.create_check_constraint(
            "ck_manifests_not_both_decided", "ratified_at IS NULL OR rejected_at IS NULL"
        )
        batch.create_check_constraint(
            "ck_manifests_declined_iff_rejected",
            "(status = 'declined') = (rejected_at IS NOT NULL)",
        )
    op.create_index(
        "ix_manifests_proposals",
        "manifests",
        ["status", "created_at"],
        postgresql_where=sa.text("proposed_from_run_id IS NOT NULL"),
        sqlite_where=sa.text("proposed_from_run_id IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_index("ix_manifests_proposals", table_name="manifests")
    # Declined proposals have no 0.4 representation; they go back to pending, keeping their
    # note, rather than being deleted or silently ratified.
    op.execute(
        "UPDATE manifests SET status = 'proposed', rejected_by = NULL, rejected_by_subject = NULL,"
        " rejected_at = NULL WHERE status = 'declined'"
    )
    with op.batch_alter_table("manifests") as batch:
        batch.drop_constraint("ck_manifests_declined_iff_rejected", type_="check")
        batch.drop_constraint("ck_manifests_not_both_decided", type_="check")
        batch.drop_constraint("ck_manifests_rejecter_iff_rejected", type_="check")
        batch.drop_constraint("ck_manifests_proposal_pending_or_ratified", type_="check")
        batch.create_check_constraint("ck_manifests_proposal_pending_or_ratified", PROPOSAL_OLD)
        batch.drop_constraint("ck_manifests_status", type_="check")
        batch.create_check_constraint("ck_manifests_status", STATUS_OLD)
    op.drop_column("manifests", "rejected_at")
    op.drop_column("manifests", "rejected_by_subject")
    op.drop_column("manifests", "rejected_by")
