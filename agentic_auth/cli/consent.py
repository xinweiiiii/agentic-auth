"""``agentic-auth consent`` — read step-up challenges (0.5.0).

Read-only on purpose: there is no command that approves, declines or expires a challenge.
Only the consenting human answers one, through the control plane's completion route.
"""

from __future__ import annotations

import json

import httpx
import typer
from rich import print as rprint

consent_app = typer.Typer(help="Step-up consent: see which challenges are waiting")


@consent_app.command("step-ups")
def step_ups(
    status: str = typer.Option(
        "pending", "--status", help="pending | approved | declined | expired | any"
    ),
    session: str | None = typer.Option(None, "--session", help="Only this session"),
    base_url: str = typer.Option("http://localhost:8000", "--url"),
    token: str = typer.Option(
        ..., "--token", envvar=["AGENTIC_AUTH_AUDIT_READ_TOKEN", "AGENTIC_AUTH_ADMIN_TOKEN"]
    ),
) -> None:
    """List step-up challenges, newest first."""
    rows: list[dict] = []
    cursor: str | None = None
    with httpx.Client(
        base_url=base_url.rstrip("/"),
        headers={"Authorization": f"Bearer {token}"},
        timeout=httpx.Timeout(30.0),
    ) as client:
        while True:
            params: dict[str, str | int] = {"status": status, "limit": 200}
            if session:
                params["session_id"] = session
            if cursor:
                params["cursor"] = cursor
            response = client.get("/v1/consent/step-up", params=params)
            if response.status_code != 200:
                rprint(f"[red]could not list:[/red] {response.status_code} {response.text}")
                raise typer.Exit(code=1)
            body = response.json()
            rows.extend(body["data"])
            cursor = body["page"]["next_cursor"]
            if not cursor:
                break
    rprint(json.dumps(rows, indent=2))


__all__ = ["consent_app"]
