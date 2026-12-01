"""Step-up challenges, readable by status, never decidable from here (feature 013, OSS-5b).

The challenge id is the secret that completes a challenge, so no listing may ever contain it
or anything derived from it.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text

from tests.conftest import ADMIN_TOKEN
from tests.integration.test_stepup import CONSENTED, _blocked_hop, _consented_session

LIST = "/v1/consent/step-up"
READER = "test-audit-reader"


@pytest.fixture
async def granular(client, admin_headers, flags):
    from tests.fixtures.bank import bank_docs
    from tests.fixtures.hops import register_agents

    flags(
        consent_granularity_enabled=True,
        step_up_enabled=True,
        taint_enforcement_enabled=False,
        audit_read_token=READER,
    )
    await register_agents(client, admin_headers, bank_docs(widened=True, trust_kb=True))


async def _challenge(client, admin_headers) -> tuple[dict, dict]:
    session = await _consented_session(client, admin_headers, CONSENTED)
    _, decision = await _blocked_hop(client, session)
    assert decision["step_up"], decision
    return session, decision["step_up"]


async def _answer(client, challenge, approved: bool):
    r = await client.post(
        "/v1/consent/step-up/complete",
        headers={"Authorization": f"Bearer {ADMIN_TOKEN}"},
        json={"challenge_id": challenge["challenge_id"], "approved": approved},
    )
    assert r.status_code == 200, r.text


async def _list(client, **params):
    r = await client.get(LIST, headers={"Authorization": f"Bearer {READER}"}, params=params)
    assert r.status_code == 200, r.text
    return r.json()


async def test_each_challenge_lands_in_its_status(
    client, admin_headers, granular, db_session
) -> None:
    s_ok, approved = await _challenge(client, admin_headers)
    s_no, declined = await _challenge(client, admin_headers)
    s_old, expired = await _challenge(client, admin_headers)
    s_open, pending = await _challenge(client, admin_headers)
    await _answer(client, approved, True)
    await _answer(client, declined, False)
    await db_session.execute(
        text("ALTER TABLE step_up_challenges DISABLE TRIGGER step_up_challenges_no_update_delete")
    )
    await db_session.execute(
        text("UPDATE step_up_challenges SET expires_at = :t WHERE session_id = :s"),
        {"t": datetime.now(UTC) - timedelta(seconds=1), "s": s_old["session_id"]},
    )
    await db_session.execute(
        text("ALTER TABLE step_up_challenges ENABLE TRIGGER step_up_challenges_no_update_delete")
    )
    await db_session.commit()

    by_status = {
        status: [i["session_id"] for i in (await _list(client, status=status))["data"]]
        for status in ("pending", "approved", "declined", "expired")
    }
    assert by_status == {
        "pending": [s_open["session_id"]],
        "approved": [s_ok["session_id"]],
        "declined": [s_no["session_id"]],
        "expired": [s_old["session_id"]],
    }
    everything = (await _list(client, status="any"))["data"]
    assert len(everything) == 4
    assert [i["created_at"] for i in everything] == sorted(
        (i["created_at"] for i in everything), reverse=True
    )
    item = next(i for i in everything if i["status"] == "approved")
    assert item["requested_scope"] == "kb.internal"
    assert item["decided_by"] == "admin" and item["decided_at"]
    assert item["expires_at"] and item["blocked_action_id"] and item["blocked_hop"] == 2
    assert item["reason"] == "SCOPE_NOT_CONSENTED"


async def test_no_listing_ever_contains_the_challenge_secret(
    client, admin_headers, granular
) -> None:
    _, challenge = await _challenge(client, admin_headers)
    secret = challenge["challenge_id"]
    digest = hashlib.sha256(secret.encode()).hexdigest()
    for status in ("pending", "any"):
        raw = json.dumps(await _list(client, status=status))
        assert secret not in raw and digest not in raw
    item = (await _list(client))["data"][0]
    assert uuid.UUID(item["id"]), "the listing's own id, not the challenge id"
    assert set(item) == {
        "id",
        "session_id",
        "blocked_action_id",
        "blocked_hop",
        "requested_scope",
        "target",
        "reason",
        "status",
        "created_at",
        "expires_at",
        "decided_by",
        "decided_at",
    }


async def test_filter_by_session_and_page(client, admin_headers, granular) -> None:
    first, _ = await _challenge(client, admin_headers)
    await _challenge(client, admin_headers)
    await _challenge(client, admin_headers)
    only = (await _list(client, session_id=first["session_id"]))["data"]
    assert [i["session_id"] for i in only] == [first["session_id"]]
    page1 = await _list(client, limit=2)
    page2 = await _list(client, limit=2, cursor=page1["page"]["next_cursor"])
    ids = [i["id"] for i in page1["data"] + page2["data"]]
    assert len(ids) == 3 == len(set(ids)) and page2["page"]["next_cursor"] is None


async def test_grants_from_before_the_listing_existed_still_appear(
    client, admin_headers, granular, db_session
) -> None:
    """An answered challenge raised before 0.5.0 has a grant but no challenge row."""
    _, challenge = await _challenge(client, admin_headers)
    await _answer(client, challenge, True)
    await db_session.execute(
        text("ALTER TABLE step_up_challenges DISABLE TRIGGER step_up_challenges_no_update_delete")
    )
    await db_session.execute(text("DELETE FROM step_up_challenges"))
    await db_session.execute(
        text("ALTER TABLE step_up_challenges ENABLE TRIGGER step_up_challenges_no_update_delete")
    )
    await db_session.commit()
    approved = (await _list(client, status="approved"))["data"]
    assert len(approved) == 1
    assert approved[0]["expires_at"] is None and approved[0]["blocked_hop"] is None
    assert (await _list(client, status="pending"))["data"] == []


async def test_access_and_validation(client, admin_headers, granular) -> None:
    assert (await client.get(LIST)).status_code == 401
    assert (await client.get(LIST, headers=admin_headers)).status_code == 200
    bad = await client.get(LIST, headers=admin_headers, params={"status": "maybe"})
    assert bad.status_code == 422


async def test_absent_when_step_up_is_disabled(client, admin_headers, flags) -> None:
    flags(step_up_enabled=False)
    assert (await client.get(LIST, headers=admin_headers)).status_code == 404


@pytest.mark.parametrize("verb", ["approve", "decline", "expire"])
async def test_there_is_no_operator_decision_route(client, admin_headers, granular, verb) -> None:
    _, challenge = await _challenge(client, admin_headers)
    item = (await _list(client))["data"][0]
    for path in (f"{LIST}/{item['id']}/{verb}", f"{LIST}/{item['id']}"):
        r = await client.post(path, headers=admin_headers, json={})
        assert r.status_code in (404, 405), (path, r.status_code)
    assert (await _list(client))["data"][0]["status"] == "pending"


@pytest.mark.parametrize(
    "statement", ["UPDATE step_up_challenges SET reason = 'x'", "DELETE FROM step_up_challenges"]
)
async def test_the_record_is_append_only(
    client, admin_headers, granular, db_session, writer_engine, statement
) -> None:
    from sqlalchemy.exc import DBAPIError

    from tests.integration.test_audit_append_only import (
        APPEND_ONLY,
        INSUFFICIENT_PRIVILEGE,
        _sqlstate,
    )

    await _challenge(client, admin_headers)
    with pytest.raises(DBAPIError) as owner:
        await db_session.execute(text(statement))
    await db_session.rollback()
    assert _sqlstate(owner.value) == APPEND_ONLY
    async with writer_engine.connect() as conn:
        with pytest.raises(DBAPIError) as runtime:
            await conn.execute(text(statement))
    assert _sqlstate(runtime.value) == INSUFFICIENT_PRIVILEGE
