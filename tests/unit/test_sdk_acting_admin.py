"""The SDK sends the acting person only on admin decisions (feature 013, OSS-2)."""

from __future__ import annotations

import httpx
import pytest

from agentic_auth.errors import QueryValidationError
from agentic_auth.sdk import AgenticAuthClient

DANA = "https://idp.example|u42|Dana Ops"


def _client(seen: list[httpx.Request], **kw) -> AgenticAuthClient:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path.endswith("/ratify"):
            return httpx.Response(201, json={"status": "reconciled"})
        if request.url.path.endswith("/revoke"):
            return httpx.Response(200, json={"status": "revoked"})
        return httpx.Response(200, json={"data": [], "page": {"next_cursor": None}})

    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return AgenticAuthClient("http://cp.test", admin_token="t", client=http, **kw)


async def test_ratify_and_revoke_carry_the_header() -> None:
    seen: list[httpx.Request] = []
    sdk = _client(seen, acting_admin=DANA)
    await sdk.admin.ratify_proposal("a1", "r1", note="fine")
    await sdk.revoke("a1", reason="leaked")
    assert [r.headers.get("Agentic-Auth-Acting-Admin") for r in seen] == [DANA, DANA]


async def test_reads_never_carry_it() -> None:
    seen: list[httpx.Request] = []
    sdk = _client(seen, acting_admin=DANA)
    await sdk.audit.decisions()
    assert "Agentic-Auth-Acting-Admin" not in seen[0].headers


async def test_absent_by_default() -> None:
    seen: list[httpx.Request] = []
    await _client(seen).revoke("a1")
    assert "Agentic-Auth-Acting-Admin" not in seen[0].headers


def test_a_malformed_value_fails_at_construction() -> None:
    with pytest.raises(QueryValidationError):
        AgenticAuthClient("http://cp.test", admin_token="t", acting_admin="nope")
