"""Audit filters by target, data class and policy version (feature 013, OSS-6, US5)."""

from __future__ import annotations

import pytest

from tests.fixtures.audit_rows import insert_decision
from tests.fixtures.bank import BANK_ASSISTANT, bank_docs
from tests.fixtures.hops import consent_session, register_agents

KB, ACCT = "mcp://kb.internal/search", "mcp://accounts.internal/read_account"


@pytest.fixture
async def rows(client, admin_headers, _sessionmaker):
    await register_agents(client, admin_headers, bank_docs())
    sid = (await consent_session(client, admin_headers, BANK_ASSISTANT))["session_id"]
    spec = [
        (KB, "kb.public", 1, "allow"),
        (KB, "kb.internal", 2, "deny"),
        (ACCT, "account.read", 2, "allow"),
        (ACCT, "account.read", 3, "deny"),
    ]
    made = []
    async with _sessionmaker() as db:
        for target, dc, pv, outcome in spec:
            made.append(
                await insert_decision(
                    db,
                    sid,
                    target=target,
                    data_class=dc,
                    policy_version=pv,
                    outcome=outcome,
                    deny_reason="OUT_OF_SCOPE" if outcome == "deny" else None,
                )
            )
        await db.commit()
    return made


@pytest.mark.parametrize("path", ["/v1/audit/decisions", "/v1/audit/decisions/feed"])
@pytest.mark.parametrize(
    ("params", "expected"),
    [
        ({"target": KB}, [0, 1]),
        ({"data_class": "account.read"}, [2, 3]),
        ({"policy_version": "2"}, [1, 2]),
        ({"target": ACCT, "outcome": "deny"}, [3]),
        ({"target": KB, "data_class": "kb.internal", "policy_version": "2"}, [1]),
        ({"target": "mcp://nothing/here"}, []),
    ],
)
async def test_filters_match_exactly_and_combine(
    client, admin_headers, rows, path, params, expected
) -> None:
    body = (await client.get(path, headers=admin_headers, params={**params, "limit": 50})).json()
    assert sorted(r["id"] for r in body["data"]) == sorted(str(rows[i].id) for i in expected)


@pytest.mark.parametrize(
    "params",
    [
        {"policy_version": "0"},
        {"policy_version": "abc"},
        {"target": "x" * 513},
        {"data_class": "y" * 129},
    ],
)
async def test_invalid_values_are_422(client, admin_headers, rows, params) -> None:
    r = await client.get("/v1/audit/decisions", headers=admin_headers, params=params)
    assert r.status_code == 422, r.text
    assert r.json()["error"]["details"]["fields"][0]["loc"][0] == "query"
