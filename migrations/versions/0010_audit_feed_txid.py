"""Audit feed: the writing transaction's id on every audit row

Revision ID: 0010_audit_feed_txid
Revises: 0009_acting_admin_attribution

0.5.0. ``GET /v1/audit/decisions/feed`` reads the audit log forward without ever skipping a
row. ``seq`` cannot be the cursor on its own: it is assigned at INSERT, so two writers can
commit in the opposite order to their ``seq``, and a reader that has moved past the higher one
would never see the lower. The feed instead orders by ``(txid, seq)`` and only serves rows
written by transactions older than the oldest one still running
(``pg_snapshot_xmin(pg_current_snapshot())``), all of which have finished.

- ``audit_decisions.txid BIGINT NOT NULL``. Added with ``DEFAULT 0``, which PostgreSQL 11+
  applies without rewriting the table and without an UPDATE, so the append-only trigger is
  never involved. Existing rows read 0 and come first in the feed, in ``seq`` order. The
  default is then switched to the current transaction id for new rows.
- ``ix_audit_decisions_txid_seq (txid, seq)``, built CONCURRENTLY so a large log stays
  writable. An INVALID index left by an interrupted build is dropped first.

Needs PostgreSQL 13+ (``pg_current_xact_id``). SQLite (the embedded store) serialises
writers, so ``txid`` stays 0 there and ``seq`` order is already commit order.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0010_audit_feed_txid"
down_revision = "0009_acting_admin_attribution"
branch_labels = None
depends_on = None

INDEX = "ix_audit_decisions_txid_seq"
TXID_DEFAULT = "(pg_current_xact_id()::text::bigint)"


def upgrade() -> None:
    bind = op.get_bind()
    op.add_column(
        "audit_decisions",
        sa.Column("txid", sa.BigInteger(), nullable=False, server_default="0"),
    )
    if bind.dialect.name != "postgresql":
        op.create_index(INDEX, "audit_decisions", ["txid", "seq"])
        return
    version = bind.execute(sa.text("SELECT current_setting('server_version_num')::int")).scalar()
    if version is None or version < 130000:
        raise RuntimeError(f"PostgreSQL 13 or later is required (found {version})")
    op.execute(f"ALTER TABLE audit_decisions ALTER COLUMN txid SET DEFAULT {TXID_DEFAULT}")
    with op.get_context().autocommit_block():
        op.execute(
            f"DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = "
            f"i.indexrelid WHERE c.relname = '{INDEX}' AND NOT i.indisvalid) THEN "
            f"EXECUTE 'DROP INDEX CONCURRENTLY {INDEX}'; END IF; END $$"
        )
        op.execute(
            f"CREATE INDEX CONCURRENTLY IF NOT EXISTS {INDEX} ON audit_decisions (txid, seq)"
        )


def downgrade() -> None:
    op.drop_index(INDEX, table_name="audit_decisions")
    op.drop_column("audit_decisions", "txid")
