"""SDK and CLI for proposals (feature 013, OSS-4, OSS-5)."""

from __future__ import annotations

import json

import httpx
from typer.testing import CliRunner

from agentic_auth.cli import app
from agentic_auth.sdk import AgenticAuthClient

DANA = "https://idp.example|u42|Dana Ops"


def _sdk(seen: list[httpx.Request], **kw) -> AgenticAuthClient:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.method == "POST":
            return httpx.Response(200, json={"status": "rejected"})
        return httpx.Response(200, json={"data": [], "page": {"next_cursor": None, "limit": 50}})

    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return AgenticAuthClient(
        "http://cp.test", admin_token="adm", audit_token="rd", client=http, **kw
    )


async def test_reject_sends_note_and_acting_person() -> None:
    seen: list[httpx.Request] = []
    await _sdk(seen, acting_admin=DANA).admin.reject_proposal("a1", "r1", note="no")
    req = seen[0]
    assert req.url.path == "/v1/agents/a1/proposed-manifest/reject"
    assert json.loads(req.content) == {"run_id": "r1", "note": "no"}
    assert req.headers["Agentic-Auth-Acting-Admin"] == DANA
    assert req.headers["authorization"] == "Bearer adm"


async def test_listing_uses_the_reader_token() -> None:
    seen: list[httpx.Request] = []
    await _sdk(seen).audit.proposals(status="any")
    assert seen[0].url.params["status"] == "any"
    assert seen[0].headers["authorization"] == "Bearer rd"


def test_cli_reject_and_list(monkeypatch) -> None:
    seen: list[httpx.Request] = []
    pages = [
        {"data": [{"agent_name": "x"}], "page": {"next_cursor": "c"}},
        {"data": [{"agent_name": "y"}], "page": {"next_cursor": None}},
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.method == "POST":
            return httpx.Response(200, json={"status": "rejected"})
        return httpx.Response(200, json=pages.pop(0))

    real = httpx.Client
    monkeypatch.setattr(
        httpx, "Client", lambda *a, **k: real(*a, transport=httpx.MockTransport(handler), **k)
    )
    runner = CliRunner()
    r = runner.invoke(
        app,
        [
            "sandbox",
            "reject",
            "a1",
            "--run",
            "r1",
            "--note",
            "no",
            "--token",
            "t",
            "--acting-admin",
            DANA,
        ],
    )
    assert r.exit_code == 0, r.output
    assert seen[0].headers["Agentic-Auth-Acting-Admin"] == DANA
    r = runner.invoke(app, ["sandbox", "proposals", "--status", "any", "--token", "t"])
    assert r.exit_code == 0, r.output
    assert [x["agent_name"] for x in json.loads(r.stdout)] == ["x", "y"]
    assert seen[-1].url.params["cursor"] == "c"
