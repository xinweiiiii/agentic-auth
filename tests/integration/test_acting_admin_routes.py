"""Admin writes name the person who made them (feature 013, OSS-2, US1)."""

from __future__ import annotations

import pytest

from tests.conftest import ADMIN_TOKEN
from tests.fixtures.coldstart import proposal, register

DANA = "https://idp.example|u42|Dana Ops"
HEADER = "Agentic-Auth-Acting-Admin"


@pytest.fixture
async def enabled(flags):
    flags(sandbox_enabled=True)


@pytest.fixture
async def pending(client, admin_headers, enabled, db_session):
    agent = await register(client, admin_headers, "attribution-agent")
    run_id = await proposal(client, admin_headers, agent, db_session)
    return agent, run_id


async def _ratify(client, headers, agent, run_id, **extra):
    return await client.post(
        f"/v1/agents/{agent['id']}/proposed-manifest/ratify",
        headers=headers,
        json={"run_id": run_id, **extra},
    )


async def test_ratify_records_the_acting_person(client, admin_headers, pending) -> None:
    agent, run_id = pending
    r = await _ratify(client, {**admin_headers, HEADER: DANA}, agent, run_id, note="looks right")
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["ratified_by"] == "Dana Ops"
    assert body["ratified_by_subject"] == "https://idp.example|u42"
    assert body["note"] == "looks right"

    read = (
        await client.get(
            f"/v1/agents/{agent['id']}/proposed-manifest",
            headers=admin_headers,
            params={"run_id": run_id},
        )
    ).json()
    assert read["status"] == "ratified"
    assert read["ratified_by"] == "Dana Ops"
    assert read["ratified_by_subject"] == "https://idp.example|u42"
    assert read["decision_note"] == "looks right"


async def test_without_the_header_the_record_says_admin(client, admin_headers, pending) -> None:
    agent, run_id = pending
    body = (await _ratify(client, admin_headers, agent, run_id)).json()
    assert body["ratified_by"] == "admin"
    assert body["ratified_by_subject"] is None


async def test_a_malformed_value_changes_nothing(client, admin_headers, pending) -> None:
    agent, run_id = pending
    r = await _ratify(client, {**admin_headers, HEADER: "only|two"}, agent, run_id)
    assert r.status_code == 422
    assert r.json()["error"]["details"]["fields"][0]["loc"] == ["header", HEADER]
    read = (
        await client.get(
            f"/v1/agents/{agent['id']}/proposed-manifest",
            headers=admin_headers,
            params={"run_id": run_id},
        )
    ).json()
    assert read["status"] == "proposed"


async def test_a_non_admin_token_with_the_header_is_refused_before_it_is_read(
    client, admin_headers, pending
) -> None:
    """Admin writes refuse any other token outright, so the header never gets a say."""
    agent, run_id = pending
    r = await _ratify(
        client, {"Authorization": "Bearer not-the-admin-token", HEADER: DANA}, agent, run_id
    )
    assert r.status_code == 401
    read = (
        await client.get(
            f"/v1/agents/{agent['id']}/proposed-manifest",
            headers=admin_headers,
            params={"run_id": run_id},
        )
    ).json()
    assert read["status"] == "proposed" and read["ratified_by"] is None


async def test_the_dependency_ignores_the_header_without_the_admin_token(
    metrics_registry, caplog
) -> None:
    from agentic_auth.api.deps import acting_admin

    assert await acting_admin("Bearer an-audit-reader-token", DANA) is None
    assert await acting_admin(None, DANA) is None
    assert metrics_registry.acting_admin_ignored._value.get() == 2  # noqa: SLF001
    assert "acting-admin header ignored" in caplog.text
    assert "Dana Ops" not in caplog.text
    named = await acting_admin(f"Bearer {ADMIN_TOKEN}", DANA)
    assert named is not None and named.display_name == "Dana Ops"


async def test_a_second_ratify_is_refused_and_names_the_first(
    client, admin_headers, pending
) -> None:
    agent, run_id = pending
    assert (
        await _ratify(client, {**admin_headers, HEADER: DANA}, agent, run_id)
    ).status_code == 201
    again = await _ratify(client, admin_headers, agent, run_id)
    assert again.status_code == 409
    err = again.json()["error"]
    assert err["code"] == "proposal_already_decided"
    assert err["details"]["decided_by"] == "Dana Ops"
    assert err["details"]["status"] == "ratified"
    assert err["details"]["decided_at"]


@pytest.fixture
async def enrolled_agent(client, admin_headers, flags, fake_idp, principal_assertion_for):
    """One enrolled agent, so it has a trust anchor to revoke."""
    from types import SimpleNamespace

    from agentic_auth.sdk import AgenticAuthClient, AgentKey
    from tests.fixtures.bank import BALANCE_AGENT, bank_docs
    from tests.fixtures.hops import register_agents

    flags(taint_enforcement_enabled=False)
    await register_agents(client, admin_headers, bank_docs(widened=True))
    ids = {
        a["name"]: a["id"]
        for a in (await client.get("/v1/agents", headers=admin_headers)).json()["data"]
    }
    sdk = AgenticAuthClient(base_url="http://test", admin_token=ADMIN_TOKEN, client=client)
    enrolled = await sdk.enroll(
        ids[BALANCE_AGENT],
        key=AgentKey.generate(),
        agent_name=BALANCE_AGENT,
        principal_assertion=principal_assertion_for(BALANCE_AGENT),
    )
    assert enrolled["status"] == "enrolled"
    return SimpleNamespace(agent_id=ids[BALANCE_AGENT])


async def test_revoke_records_the_acting_person(client, admin_headers, enrolled_agent) -> None:
    agent_id = enrolled_agent.agent_id
    r = await client.post(
        f"/v1/agents/{agent_id}/revoke",
        headers={**admin_headers, HEADER: DANA},
        json={"reason": "key leaked"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["revoked_by"] == "Dana Ops"
    assert r.json()["revoked_by_subject"] == "https://idp.example|u42"

    repeat = await client.post(
        f"/v1/agents/{agent_id}/revoke",
        headers={"Authorization": f"Bearer {ADMIN_TOKEN}", HEADER: "iss|other|Someone Else"},
        json={},
    )
    assert repeat.status_code == 200
    assert repeat.json()["revoked_by"] == "Dana Ops", "an idempotent repeat keeps the first revoker"


async def test_revoke_without_the_header_says_admin(client, admin_headers, enrolled_agent) -> None:
    agent_id = enrolled_agent.agent_id
    body = (
        await client.post(f"/v1/agents/{agent_id}/revoke", headers=admin_headers, json={})
    ).json()
    assert body["revoked_by"] == "admin" and body["revoked_by_subject"] is None
