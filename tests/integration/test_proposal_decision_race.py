"""One decision per proposal, even when two arrive at once (feature 013, FR-018)."""

from __future__ import annotations

import asyncio

import pytest

from tests.fixtures.coldstart import proposal, register


@pytest.fixture
async def pending(client, admin_headers, flags, db_session):
    flags(sandbox_enabled=True)
    agent = await register(client, admin_headers, "race-agent")
    return agent, await proposal(client, admin_headers, agent, db_session)


async def test_two_concurrent_ratifies_one_wins(client, admin_headers, pending) -> None:
    agent, run_id = pending
    url = f"/v1/agents/{agent['id']}/proposed-manifest/ratify"
    results = await asyncio.gather(
        *(
            client.post(
                url,
                headers={**admin_headers, "Agentic-Auth-Acting-Admin": f"iss|u{i}|Admin {i}"},
                json={"run_id": run_id},
            )
            for i in range(2)
        )
    )
    codes = sorted(r.status_code for r in results)
    assert codes == [201, 409], [r.text for r in results]
    winner = next(r for r in results if r.status_code == 201).json()["ratified_by"]
    loser = next(r for r in results if r.status_code == 409).json()["error"]["details"]
    assert loser["decided_by"] == winner


async def test_ratify_and_reject_at_once_one_wins(client, admin_headers, pending) -> None:
    agent, run_id = pending
    base = f"/v1/agents/{agent['id']}/proposed-manifest"
    results = await asyncio.gather(
        client.post(f"{base}/ratify", headers=admin_headers, json={"run_id": run_id}),
        client.post(f"{base}/reject", headers=admin_headers, json={"run_id": run_id, "note": "n"}),
    )
    codes = sorted(r.status_code for r in results)
    assert codes in ([200, 409], [201, 409]), [r.text for r in results]
