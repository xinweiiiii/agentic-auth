"""Acting-person attribution on admin writes

Revision ID: 0009_acting_admin_attribution
Revises: 0008_mcp_oauth_baseline

0.5.0. An admin write can name the person it was made for (``Agentic-Auth-Acting-Admin``).

- ``manifests.ratified_by_subject``: the acting person's ``issuer|subject``. ``ratified_by``
  keeps holding the display name, or ``admin`` when no person was named, as in 0.4.
- ``manifests.decision_note``: the note an administrator gave when deciding a proposal.
  Ratify accepted one since 0.3.0 but did not keep it.
- ``trust_anchors.revoked_by`` and ``revoked_by_subject``: who revoked. Revocations made
  before this migration keep both NULL: nobody recorded it, and inventing ``admin`` would be
  a guess.

Additive, nullable, no backfill.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0009_acting_admin_attribution"
down_revision = "0008_mcp_oauth_baseline"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("manifests", sa.Column("ratified_by_subject", sa.String(512), nullable=True))
    op.add_column("manifests", sa.Column("decision_note", sa.String(1024), nullable=True))
    op.add_column("trust_anchors", sa.Column("revoked_by", sa.String(255), nullable=True))
    op.add_column("trust_anchors", sa.Column("revoked_by_subject", sa.String(512), nullable=True))
    op.create_check_constraint(
        "ck_trust_anchors_revoker_iff_revoked",
        "trust_anchors",
        "revoked_by IS NULL OR revoked_at IS NOT NULL",
    )


def downgrade() -> None:
    op.drop_constraint("ck_trust_anchors_revoker_iff_revoked", "trust_anchors", type_="check")
    op.drop_column("trust_anchors", "revoked_by_subject")
    op.drop_column("trust_anchors", "revoked_by")
    op.drop_column("manifests", "decision_note")
    op.drop_column("manifests", "ratified_by_subject")
