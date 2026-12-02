"""``GET /v1/agents`` with an agent whose newest row is a proposal (regression, 0.5.0)."""

from __future__ import annotations

from tests.fixtures.coldstart import proposal, register


async def test_listing_agents_works_while_a_proposal_is_pending(
    client, admin_headers, flags, db_session
) -> None:
    flags(sandbox_enabled=True)
    agent = await register(client, admin_headers, "pending-listed")
    run_id = await proposal(client, admin_headers, agent, db_session)

    r = await client.get("/v1/agents", headers=admin_headers)
    assert r.status_code == 200, r.text
    row = next(a for a in r.json()["data"] if a["name"] == "pending-listed")
    assert row["latest_status"] == "proposed"

    await client.post(
        f"/v1/agents/{agent['id']}/proposed-manifest/reject",
        headers=admin_headers,
        json={"run_id": run_id, "note": "no"},
    )
    row = next(
        a
        for a in (await client.get("/v1/agents", headers=admin_headers)).json()["data"]
        if a["name"] == "pending-listed"
    )
    assert row["latest_status"] is None and row["latest_manifest_version"] is None
