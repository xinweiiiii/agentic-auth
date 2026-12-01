"""The CLI sends the acting person on admin decisions (feature 013, OSS-2)."""

from __future__ import annotations

import httpx
import pytest
from typer.testing import CliRunner

from agentic_auth.cli import app

runner = CliRunner()
DANA = "https://idp.example|u42|Dana Ops"


@pytest.fixture
def seen(monkeypatch):
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.path.endswith("/ratify"):
            return httpx.Response(201, json={"status": "reconciled", "ratified_by": "Dana Ops"})
        return httpx.Response(
            200,
            json={
                "status": "revoked",
                "trust_anchor_version": 2,
                "revoked_at": "2026-12-01T10:00:00Z",
                "revoked_by": "Dana Ops",
            },
        )

    transport = httpx.MockTransport(handler)
    real_client, real_async = httpx.Client, httpx.AsyncClient
    monkeypatch.setattr(httpx, "Client", lambda *a, **k: real_client(*a, transport=transport, **k))
    monkeypatch.setattr(
        httpx, "AsyncClient", lambda *a, **k: real_async(*a, transport=transport, **k)
    )
    return requests


def test_ratify_sends_the_header_and_note(seen):
    result = runner.invoke(
        app,
        [
            "sandbox",
            "ratify",
            "agent-1",
            "--run",
            "run-1",
            "--token",
            "t",
            "--note",
            "ok",
            "--acting-admin",
            DANA,
        ],
    )
    assert result.exit_code == 0, result.output
    (req,) = seen
    assert req.headers["Agentic-Auth-Acting-Admin"] == DANA
    assert b'"note":"ok"' in req.content.replace(b" ", b"")


def test_ratify_reads_the_env_var(seen, monkeypatch):
    monkeypatch.setenv("AGENTIC_AUTH_ACTING_ADMIN", DANA)
    result = runner.invoke(app, ["sandbox", "ratify", "agent-1", "--run", "run-1", "--token", "t"])
    assert result.exit_code == 0, result.output
    assert seen[0].headers["Agentic-Auth-Acting-Admin"] == DANA


def test_ratify_without_it_sends_no_header(seen):
    result = runner.invoke(app, ["sandbox", "ratify", "agent-1", "--run", "run-1", "--token", "t"])
    assert result.exit_code == 0, result.output
    assert "Agentic-Auth-Acting-Admin" not in seen[0].headers


def test_revoke_sends_the_header(seen):
    result = runner.invoke(
        app, ["identity", "revoke", "agent-1", "--admin-token", "t", "--acting-admin", DANA]
    )
    assert result.exit_code == 0, result.output
    assert seen[0].headers["Agentic-Auth-Acting-Admin"] == DANA


def test_a_malformed_value_fails_before_any_request(seen):
    result = runner.invoke(
        app, ["identity", "revoke", "agent-1", "--admin-token", "t", "--acting-admin", "a|b"]
    )
    assert result.exit_code != 0
    assert seen == []
