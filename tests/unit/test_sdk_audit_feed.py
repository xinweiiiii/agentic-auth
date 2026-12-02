"""SDK: one feed page, and a resumable tail (feature 013, OSS-3)."""

from __future__ import annotations

import httpx

from agentic_auth.sdk import AgenticAuthClient


def _row(n: int) -> dict:
    return {"id": f"a{n}", "seq": n, "feed_position": f"p{n}"}


async def test_feed_passes_after_limit_and_filters() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200, json={"data": [], "page": {"next_after": "x", "caught_up": True, "limit": 5}}
        )

    sdk = AgenticAuthClient(
        "http://cp.test",
        audit_token="r",
        client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )
    await sdk.audit.feed(after="now", limit=5, agent="a1", enforced=False)
    q = seen[0].url.params
    assert seen[0].url.path == "/v1/audit/decisions/feed"
    assert (q["after"], q["limit"], q["agent"], q["enforced"]) == ("now", "5", "a1", "false")
    assert seen[0].headers["authorization"] == "Bearer r"


async def test_tail_yields_in_order_and_tracks_its_position() -> None:
    pages = [
        {"data": [_row(1), _row(2)], "page": {"next_after": "p2", "caught_up": False}},
        {"data": [], "page": {"next_after": "p2", "caught_up": True}},
        {"data": [_row(3)], "page": {"next_after": "p3", "caught_up": True}},
    ]
    afters: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        afters.append(request.url.params["after"])
        return httpx.Response(200, json=pages.pop(0))

    sdk = AgenticAuthClient(
        "http://cp.test",
        audit_token="r",
        client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )
    tail = sdk.audit.tail(after="p0", poll_s=0)
    got = []
    async for row in tail:
        got.append(row["id"])
        if len(got) == 3:
            break
    assert got == ["a1", "a2", "a3"]
    assert tail.position == "p3"
    assert afters == ["p0", "p2", "p2"]
