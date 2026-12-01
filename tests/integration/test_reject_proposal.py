"""Rejecting a cold-start proposal (feature 013, OSS-4, US3)."""

from __future__ import annotations

import uuid

import pytest

from tests.fixtures.coldstart import completed_run, proposal, register, trace_with

DANA = "https://idp.example|u42|Dana Ops"
HEADER = "Agentic-Auth-Acting-Admin"


@pytest.fixture
async def pending(client, admin_headers, flags, db_session):
    flags(sandbox_enabled=True)
    agent = await register(client, admin_headers, "reject-agent")
    return agent, await proposal(client, admin_headers, agent, db_session)


def _url(agent, verb):
    return f"/v1/agents/{agent['id']}/proposed-manifest/{verb}"


async def _read(client, admin_headers, agent, run_id):
    return (
        await client.get(
            f"/v1/agents/{agent['id']}/proposed-manifest",
            headers=admin_headers,
            params={"run_id": run_id},
        )
    ).json()


async def test_reject_records_who_why_and_when(client, admin_headers, pending) -> None:
    agent, run_id = pending
    r = await client.post(
        _url(agent, "reject"),
        headers={**admin_headers, HEADER: DANA},
        json={"run_id": run_id, "note": "  unexpected writes  "},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "rejected"
    assert body["rejected_by"] == "Dana Ops"
    assert body["rejected_by_subject"] == "https://idp.example|u42"
    assert body["rejected_at"] and body["note"] == "unexpected writes"

    read = await _read(client, admin_headers, agent, run_id)
    assert read["status"] == "rejected" and read["decision_note"] == "unexpected writes"
    assert read["ratified_by"] is None


@pytest.mark.parametrize("note", [None, "", "   ", "x" * 1025])
async def test_a_note_is_required_and_bounded(client, admin_headers, pending, note) -> None:
    agent, run_id = pending
    body = {"run_id": run_id} if note is None else {"run_id": run_id, "note": note}
    r = await client.post(_url(agent, "reject"), headers=admin_headers, json=body)
    assert r.status_code == 422, r.text
    assert (await _read(client, admin_headers, agent, run_id))["status"] == "proposed"


async def test_unknown_agent_or_run_is_404(client, admin_headers, pending) -> None:
    agent, _ = pending
    ghost = {"id": str(uuid.uuid4())}
    r = await client.post(
        _url(ghost, "reject"),
        headers=admin_headers,
        json={"run_id": str(uuid.uuid4()), "note": "n"},
    )
    assert r.status_code == 404
    r = await client.post(
        _url(agent, "reject"),
        headers=admin_headers,
        json={"run_id": str(uuid.uuid4()), "note": "n"},
    )
    assert r.status_code == 404


async def test_the_run_of_another_agent_is_refused(client, admin_headers, pending, db_session):
    agent, run_id = pending
    other = await register(client, admin_headers, "reject-other")
    r = await client.post(
        _url(other, "reject"), headers=admin_headers, json={"run_id": run_id, "note": "n"}
    )
    assert r.status_code in (403, 404)


async def test_deciding_twice_names_the_first_decision(client, admin_headers, pending) -> None:
    agent, run_id = pending
    await client.post(
        _url(agent, "reject"),
        headers={**admin_headers, HEADER: DANA},
        json={"run_id": run_id, "note": "no"},
    )
    for verb, body in (("ratify", {"run_id": run_id}), ("reject", {"run_id": run_id, "note": "x"})):
        r = await client.post(_url(agent, verb), headers=admin_headers, json=body)
        assert r.status_code == 409, r.text
        details = r.json()["error"]["details"]
        assert details == {
            "decided_by": "Dana Ops",
            "decided_at": details["decided_at"],
            "status": "rejected",
        }


async def test_reject_after_ratify_names_the_ratifier(client, admin_headers, pending) -> None:
    agent, run_id = pending
    await client.post(
        _url(agent, "ratify"), headers={**admin_headers, HEADER: DANA}, json={"run_id": run_id}
    )
    r = await client.post(
        _url(agent, "reject"), headers=admin_headers, json={"run_id": run_id, "note": "too late"}
    )
    assert r.status_code == 409
    assert r.json()["error"]["details"]["status"] == "ratified"
    assert r.json()["error"]["details"]["decided_by"] == "Dana Ops"


async def test_a_rejected_proposal_changes_nothing_about_the_agent(
    client, admin_headers, pending, db_session
) -> None:
    """It never becomes a manifest: no policy, no "latest manifest", and a new sandbox run can
    produce a fresh proposal."""
    from agentic_auth.repositories import manifests as manifests_repo

    agent, run_id = pending
    await client.post(
        _url(agent, "reject"), headers=admin_headers, json={"run_id": run_id, "note": "no"}
    )
    agent_id = uuid.UUID(agent["id"])
    assert await manifests_repo.latest_resolvable(db_session, agent_id) is None
    assert await manifests_repo.get_latest(db_session, agent_id) is None

    second = await completed_run(
        client, admin_headers, agent, db_session, trace=trace_with(agent["name"])
    )
    r = await client.get(
        f"/v1/agents/{agent['id']}/proposed-manifest",
        headers=admin_headers,
        params={"run_id": second},
    )
    assert r.status_code == 200 and r.json()["status"] == "proposed"
    assert (await _read(client, admin_headers, agent, run_id))["status"] == "rejected"


async def test_needs_the_admin_token(client, pending, flags) -> None:
    flags(audit_read_token="reader")
    agent, run_id = pending
    r = await client.post(
        _url(agent, "reject"),
        headers={"Authorization": "Bearer reader"},
        json={"run_id": run_id, "note": "n"},
    )
    assert r.status_code == 401


async def test_a_revoked_agent_can_be_rejected_but_not_ratified(
    client, admin_headers, pending, db_session
) -> None:
    from agentic_auth.repositories import agents as agents_repo

    agent, run_id = pending
    row = await agents_repo.get_by_id(db_session, uuid.UUID(agent["id"]))
    row.status, row.trust_anchor_version, row.principal_ref = "revoked", 1, "org:test"
    await db_session.commit()
    r = await client.post(_url(agent, "ratify"), headers=admin_headers, json={"run_id": run_id})
    assert r.status_code == 409 and r.json()["error"]["code"] == "agent_revoked"
    r = await client.post(
        _url(agent, "reject"),
        headers=admin_headers,
        json={"run_id": run_id, "note": "revoked anyway"},
    )
    assert r.status_code == 200
