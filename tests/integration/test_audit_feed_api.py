"""``GET /v1/audit/decisions/feed`` (feature 013, OSS-3)."""

from __future__ import annotations

import pytest

from tests.fixtures.audit_rows import insert_decision
from tests.fixtures.bank import BANK_ASSISTANT, bank_docs
from tests.fixtures.hops import consent_session, register_agents

FEED = "/v1/audit/decisions/feed"
READER = "test-audit-reader"


@pytest.fixture
async def rows(client, admin_headers, _sessionmaker, flags):
    flags(audit_read_token=READER)
    await register_agents(client, admin_headers, bank_docs())
    session_id = (await consent_session(client, admin_headers, BANK_ASSISTANT))["session_id"]
    async with _sessionmaker() as db:
        made = [
            await insert_decision(db, session_id, acting_agent="a1", outcome="allow"),
            await insert_decision(
                db, session_id, acting_agent="a2", outcome="deny", deny_reason="OUT_OF_SCOPE"
            ),
            await insert_decision(
                db, session_id, acting_agent="a1", outcome="deny", deny_reason="OUT_OF_SCOPE"
            ),
        ]
        await db.commit()
    return made


async def test_needs_a_reader_or_admin_token(client, admin_headers, rows) -> None:
    assert (await client.get(FEED)).status_code == 401
    assert (await client.get(FEED, headers={"Authorization": "Bearer nope"})).status_code == 401
    assert (
        await client.get(FEED, headers={"Authorization": f"Bearer {READER}"})
    ).status_code == 200
    assert (await client.get(FEED, headers=admin_headers)).status_code == 200


async def test_rows_carry_seq_and_feed_position(client, admin_headers, rows) -> None:
    body = (await client.get(FEED, headers=admin_headers)).json()
    mine = [r for r in body["data"] if r["id"] in {str(x.id) for x in rows}]
    assert [r["seq"] for r in mine] == sorted(x.seq for x in rows)
    assert all(r["feed_position"].startswith("f1.") for r in mine)
    assert body["page"]["next_after"] == body["data"][-1]["feed_position"]


async def test_filters_apply(client, admin_headers, rows) -> None:
    body = (
        await client.get(FEED, headers=admin_headers, params={"agent": "a1", "outcome": "deny"})
    ).json()
    assert [r["id"] for r in body["data"]] == [str(rows[2].id)]


async def test_after_now_is_empty_and_caught_up(client, admin_headers, rows) -> None:
    body = (await client.get(FEED, headers=admin_headers, params={"after": "now"})).json()
    assert body["data"] == [] and body["page"]["caught_up"] is True
    again = (
        await client.get(FEED, headers=admin_headers, params={"after": body["page"]["next_after"]})
    ).json()
    assert again["data"] == []


async def test_resume_from_a_row_position(client, admin_headers, rows) -> None:
    first = (await client.get(FEED, headers=admin_headers)).json()["data"]
    pos = next(r["feed_position"] for r in first if r["id"] == str(rows[0].id))
    rest = (await client.get(FEED, headers=admin_headers, params={"after": pos})).json()["data"]
    assert [r["id"] for r in rest][:2] == [str(rows[1].id), str(rows[2].id)]


@pytest.mark.parametrize(
    "params", [{"limit": 0}, {"limit": 501}, {"after": "garbage"}, {"outcome": "maybe"}]
)
async def test_invalid_input_is_422(client, admin_headers, rows, params) -> None:
    r = await client.get(FEED, headers=admin_headers, params=params)
    assert r.status_code == 422, (params, r.text)


async def test_the_history_listing_gains_the_fields_and_keeps_its_order(
    client, admin_headers, rows
) -> None:
    body = (await client.get("/v1/audit/decisions", headers=admin_headers)).json()
    seqs = [r["seq"] for r in body["data"]]
    assert seqs == sorted(seqs, reverse=True), "newest first, as before"
    assert all(r["feed_position"].startswith("f1.") for r in body["data"])


async def test_a_feed_page_matches_the_published_contract(client, admin_headers, rows) -> None:
    import jsonschema

    from tests.fixtures.contracts import component_schema

    schema = component_schema("audit-plane.openapi.yaml", "AuditFeedPage")
    body = (await client.get(FEED, headers=admin_headers, params={"limit": 2})).json()
    jsonschema.Draft202012Validator(schema).validate(body)
