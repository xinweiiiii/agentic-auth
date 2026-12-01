"""``agentic-auth audit tail`` (feature 013, OSS-3)."""

from __future__ import annotations

import json

import httpx
from typer.testing import CliRunner

from agentic_auth.cli import app

runner = CliRunner()


def test_tail_prints_ndjson_and_the_resume_position(monkeypatch) -> None:
    pages = [
        {
            "data": [{"id": "a1", "feed_position": "p1"}],
            "page": {"next_after": "p1", "caught_up": False},
        },
        {
            "data": [{"id": "a2", "feed_position": "p2"}],
            "page": {"next_after": "p2", "caught_up": True},
        },
    ]
    afters: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        afters.append(request.url.params["after"])
        assert request.url.params["agent"] == "billing-bot"
        return httpx.Response(200, json=pages.pop(0))

    real = httpx.AsyncClient
    monkeypatch.setattr(
        httpx, "AsyncClient", lambda *a, **k: real(*a, transport=httpx.MockTransport(handler), **k)
    )
    result = runner.invoke(
        app, ["audit", "tail", "--after", "start", "--agent", "billing-bot", "--token", "t"]
    )
    assert result.exit_code == 0, result.output
    lines = [json.loads(line) for line in result.stdout.splitlines()]
    assert [r["id"] for r in lines] == ["a1", "a2"]
    assert "resume: p2" in result.stderr
    assert afters == ["start", "p1"]
