"""Every proposal across agents, by status (feature 013, OSS-5, US3)."""

from __future__ import annotations

import pytest

from tests.fixtures.coldstart import proposal, register

LIST = "/v1/proposed-manifests"


@pytest.fixture
async def three(client, admin_headers, flags, db_session):
    flags(sandbox_enabled=True, audit_read_token="reader")
    made = {}
    for name in ("list-a", "list-b", "list-c"):
        agent = await register(client, admin_headers, name)
        made[name] = (agent, await proposal(client, admin_headers, agent, db_session))
    a, run_a = made["list-a"]
    b, run_b = made["list-b"]
    await client.post(
        f"/v1/agents/{a['id']}/proposed-manifest/ratify",
        headers=admin_headers,
        json={"run_id": run_a, "note": "ok"},
    )
    await client.post(
        f"/v1/agents/{b['id']}/proposed-manifest/reject",
        headers=admin_headers,
        json={"run_id": run_b, "note": "no"},
    )
    return made


def _names(body):
    return [p["agent_name"] for p in body["data"]]


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        ("proposed", ["list-c"]),
        ("ratified", ["list-a"]),
        ("rejected", ["list-b"]),
    ],
)
async def test_each_status_lists_the_right_agents(client, admin_headers, three, status, expected):
    body = (await client.get(LIST, headers=admin_headers, params={"status": status})).json()
    assert _names(body) == expected


async def test_default_is_pending_and_any_is_everything_newest_first(
    client, admin_headers, three
) -> None:
    assert _names((await client.get(LIST, headers=admin_headers)).json()) == ["list-c"]
    every = (await client.get(LIST, headers=admin_headers, params={"status": "any"})).json()
    assert _names(every) == ["list-c", "list-b", "list-a"]


async def test_items_carry_the_decision(client, admin_headers, three) -> None:
    body = (await client.get(LIST, headers=admin_headers, params={"status": "any"})).json()
    by = {p["agent_name"]: p for p in body["data"]}
    assert by["list-a"]["status"] == "ratified" and by["list-a"]["note"] == "ok"
    assert by["list-a"]["decided_by"] == "admin" and by["list-a"]["decided_at"]
    assert by["list-b"]["status"] == "rejected" and by["list-b"]["note"] == "no"
    assert by["list-c"]["decided_by"] is None and by["list-c"]["covers_no_behaviour"] is False
    for item in body["data"]:
        assert {"manifest_id", "agent_id", "run_id", "version", "created_at"} <= item.keys()


async def test_pages(client, admin_headers, three) -> None:
    first = (
        await client.get(LIST, headers=admin_headers, params={"status": "any", "limit": 2})
    ).json()
    assert len(first["data"]) == 2 and first["page"]["next_cursor"]
    rest = (
        await client.get(
            LIST,
            headers=admin_headers,
            params={"status": "any", "limit": 2, "cursor": first["page"]["next_cursor"]},
        )
    ).json()
    assert _names(first) + _names(rest) == ["list-c", "list-b", "list-a"]
    assert rest["page"]["next_cursor"] is None


async def test_access(client, three) -> None:
    assert (await client.get(LIST)).status_code == 401
    assert (await client.get(LIST, headers={"Authorization": "Bearer reader"})).status_code == 200


async def test_bad_status_is_422(client, admin_headers, three) -> None:
    assert (
        await client.get(LIST, headers=admin_headers, params={"status": "maybe"})
    ).status_code == 422
