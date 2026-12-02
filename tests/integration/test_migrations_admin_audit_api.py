"""The 0.5.0 migrations upgrade, downgrade and upgrade again on PostgreSQL (feature 013).

Runs the migrations a deployment actually applies, in a throwaway database, because the rest of
the suite builds its schema with ``create_all``. Each story's migration adds its own checks.
"""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from tests.integration.test_migration_0008 import _alembic, _columns, scratch_database  # noqa: F401

BEFORE = "0008_mcp_oauth_baseline"


async def _scalar(url: str, sql: str):
    engine = create_async_engine(url)
    try:
        async with engine.connect() as conn:
            return (await conn.execute(text(sql))).scalar()
    finally:
        await engine.dispose()


async def test_round_trip(scratch_database) -> None:  # noqa: F811
    _alembic(scratch_database, "upgrade", "head")
    # 0009: attribution
    assert {"ratified_by_subject", "decision_note"} <= await _columns(scratch_database, "manifests")
    assert {"revoked_by", "revoked_by_subject"} <= await _columns(scratch_database, "trust_anchors")
    assert (
        await _scalar(
            scratch_database,
            "SELECT 1 FROM pg_constraint WHERE conname = 'ck_trust_anchors_revoker_iff_revoked'",
        )
        == 1
    )

    # 0010: feed txid, defaulting to the writing transaction, and its index
    assert "txid" in await _columns(scratch_database, "audit_decisions")
    default = await _scalar(
        scratch_database,
        "SELECT column_default FROM information_schema.columns "
        "WHERE table_name = 'audit_decisions' AND column_name = 'txid'",
    )
    assert "pg_current_xact_id" in default
    assert (
        await _scalar(
            scratch_database,
            "SELECT indisvalid FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
            "WHERE c.relname = 'ix_audit_decisions_txid_seq'",
        )
        is True
    )

    # 0011: reject
    assert {"rejected_by", "rejected_by_subject", "rejected_at"} <= await _columns(
        scratch_database, "manifests"
    )
    status_check = await _scalar(
        scratch_database,
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'ck_manifests_status'",
    )
    assert "declined" in status_check
    assert (
        await _scalar(
            scratch_database,
            "SELECT 1 FROM pg_indexes WHERE indexname = 'ix_manifests_proposals'",
        )
        == 1
    )

    # 0012: the step-up challenge record, append-only
    assert {"challenge_hash", "expires_at", "data_class"} <= await _columns(
        scratch_database, "step_up_challenges"
    )
    assert (
        await _scalar(
            scratch_database,
            "SELECT 1 FROM pg_trigger WHERE tgname = 'step_up_challenges_no_update_delete'",
        )
        == 1
    )

    # 0013: filter and summary indexes, all valid; the plain ts index replaced
    for name in (
        "ix_audit_decisions_target_seq",
        "ix_audit_decisions_data_class_seq",
        "ix_audit_decisions_policy_version_seq",
        "ix_audit_decisions_ts_cover",
    ):
        assert (
            await _scalar(
                scratch_database,
                "SELECT indisvalid FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
                f"WHERE c.relname = '{name}'",
            )
            is True
        ), name
    assert (
        await _scalar(
            scratch_database, "SELECT 1 FROM pg_indexes WHERE indexname = 'ix_audit_decisions_ts'"
        )
        is None
    )

    _alembic(scratch_database, "downgrade", BEFORE)
    assert "ratified_by_subject" not in await _columns(scratch_database, "manifests")
    assert "revoked_by" not in await _columns(scratch_database, "trust_anchors")

    assert "txid" not in await _columns(scratch_database, "audit_decisions")
    assert "rejected_at" not in await _columns(scratch_database, "manifests")
    assert not await _columns(scratch_database, "step_up_challenges")

    _alembic(scratch_database, "upgrade", "head")
    assert "revoked_by_subject" in await _columns(scratch_database, "trust_anchors")
    assert "txid" in await _columns(scratch_database, "audit_decisions")
