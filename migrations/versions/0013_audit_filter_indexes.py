"""Indexes for the new audit filters and the summary

Revision ID: 0013_audit_filter_indexes
Revises: 0012_step_up_challenges

0.5.0. ``GET /v1/audit/decisions`` gains filters by target, data class and policy version, and
``GET /v1/audit/summary`` counts a time window. On a large audit log both need indexes:

- ``(target, seq)``, ``(data_class, seq)``, ``(policy_version, seq)`` serve a filtered first
  page newest-first without scanning the table.
- ``ix_audit_decisions_ts_cover (ts) INCLUDE (outcome, deny_reason)`` lets the summary count
  from the index alone; it replaces ``ix_audit_decisions_ts``, which it makes redundant.

All built with CREATE INDEX CONCURRENTLY so the log stays writable, outside a transaction. An
interrupted build leaves an INVALID index, which the next run drops and rebuilds. SQLite (the
embedded store) gets plain indexes.
"""

from __future__ import annotations

from alembic import op

revision = "0013_audit_filter_indexes"
down_revision = "0012_step_up_challenges"
branch_labels = None
depends_on = None

INDEXES = {
    "ix_audit_decisions_target_seq": "(target, seq)",
    "ix_audit_decisions_data_class_seq": "(data_class, seq)",
    "ix_audit_decisions_policy_version_seq": "(policy_version, seq)",
    "ix_audit_decisions_ts_cover": "(ts) INCLUDE (outcome, deny_reason)",
}


def _drop_invalid(name: str) -> str:
    return (
        f"DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = "
        f"i.indexrelid WHERE c.relname = '{name}' AND NOT i.indisvalid) THEN "
        f"EXECUTE 'DROP INDEX CONCURRENTLY {name}'; END IF; END $$"
    )


def upgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        op.create_index("ix_audit_decisions_target_seq", "audit_decisions", ["target", "seq"])
        op.create_index("ix_audit_decisions_data_class_seq", "audit_decisions",
                        ["data_class", "seq"])
        op.create_index("ix_audit_decisions_policy_version_seq", "audit_decisions",
                        ["policy_version", "seq"])
        return
    with op.get_context().autocommit_block():
        for name, columns in INDEXES.items():
            op.execute(_drop_invalid(name))
            op.execute(f"CREATE INDEX CONCURRENTLY IF NOT EXISTS {name} ON audit_decisions {columns}")
        op.execute("DROP INDEX CONCURRENTLY IF EXISTS ix_audit_decisions_ts")


def downgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        for name in ("ix_audit_decisions_target_seq", "ix_audit_decisions_data_class_seq",
                     "ix_audit_decisions_policy_version_seq"):
            op.drop_index(name, table_name="audit_decisions")
        return
    with op.get_context().autocommit_block():
        op.execute("CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_audit_decisions_ts ON audit_decisions (ts)")
        for name in INDEXES:
            op.execute(f"DROP INDEX CONCURRENTLY IF EXISTS {name}")
