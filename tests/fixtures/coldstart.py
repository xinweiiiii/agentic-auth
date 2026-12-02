"""Cold-start helpers shared by the proposal tests: an ended sandbox run, a trace with one tool."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from agentic_auth.repositories import sandbox_runs as runs_repo

KB = "mcp://kb.internal/search"


async def register(client, admin_headers, name: str) -> dict[str, Any]:
    await client.post("/v1/agents", headers=admin_headers, json={"name": name})
    listing = (await client.get("/v1/agents", headers=admin_headers)).json()["data"]
    return next(a for a in listing if a["name"] == name)


def trace_with(agent_name: str, tool: str = KB) -> dict[str, Any]:
    now = datetime.now(UTC).isoformat()
    return {
        "schema_version": 1,
        "run": {
            "started_at": now,
            "finished_at": now,
            "command": None,
            "event_files": [],
            "exit_code": 0,
        },
        "edges": [
            {
                "from": agent_name,
                "to": tool,
                "kind": "tool",
                "count": 1,
                "outcomes": {"allow": 1, "deny": 0, "observed": 0},
            }
        ],
        "unattributed": {"count": 0, "by_reason": {}},
        "recorder_errors": 0,
        "events_total": 1,
    }


async def completed_run(client, admin_headers, agent, db_session, *, trace=None) -> str:
    started = (
        await client.post(
            f"/v1/agents/{agent['id']}/sandbox",
            headers=admin_headers,
            json={"scope": "observe-only"},
        )
    ).json()
    run = await runs_repo.get(db_session, uuid.UUID(started["id"]))
    assert run is not None
    now = datetime.now(UTC)
    run.started_at = now - timedelta(seconds=30)
    run.deadline_at = now - timedelta(seconds=1)
    if trace is not None:
        run.trace = trace
    await db_session.commit()
    await client.get(f"/v1/agents/{agent['id']}/sandbox/{started['id']}", headers=admin_headers)
    return str(started["id"])


async def proposal(client, admin_headers, agent, db_session) -> str:
    """A pending proposal for ``agent``. Returns its run id."""
    run_id = await completed_run(
        client, admin_headers, agent, db_session, trace=trace_with(agent["name"])
    )
    r = await client.get(
        f"/v1/agents/{agent['id']}/proposed-manifest",
        headers=admin_headers,
        params={"run_id": run_id},
    )
    assert r.status_code == 200, r.text
    return run_id
