"""SDK and CLI for the step-up listing (feature 013, OSS-5b)."""

from __future__ import annotations

import json

import httpx
from typer.testing import CliRunner

from agentic_auth.cli import app
from agentic_auth.sdk import AgenticAuthClient


async def test_sdk_lists_with_the_reader_token() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"data": [], "page": {"next_cursor": None, "limit": 50}})

    sdk = AgenticAuthClient(
        "http://cp.test",
        admin_token="adm",
        audit_token="rd",
        client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )
    await sdk.audit.step_ups(status="expired", session_id="s1")
    req = seen[0]
    assert req.method == "GET" and req.url.path == "/v1/consent/step-up"
    assert (req.url.params["status"], req.url.params["session_id"]) == ("expired", "s1")
    assert req.headers["authorization"] == "Bearer rd"


def test_cli_pages_through_everything(monkeypatch) -> None:
    pages = [
        {"data": [{"id": "1"}], "page": {"next_cursor": "c"}},
        {"data": [{"id": "2"}], "page": {"next_cursor": None}},
    ]
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=pages.pop(0))

    real = httpx.Client
    monkeypatch.setattr(
        httpx, "Client", lambda *a, **k: real(*a, transport=httpx.MockTransport(handler), **k)
    )
    r = CliRunner().invoke(app, ["consent", "step-ups", "--status", "any", "--token", "t"])
    assert r.exit_code == 0, r.output
    assert [x["id"] for x in json.loads(r.stdout)] == ["1", "2"]
    assert all(req.method == "GET" for req in seen)


def test_there_is_no_command_that_decides_a_challenge() -> None:
    from agentic_auth.cli.consent import consent_app

    names = {c.name for c in consent_app.registered_commands}
    assert names == {"step-ups"}
