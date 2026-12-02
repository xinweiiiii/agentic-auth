"""``agentic-auth audit export`` — read-only archival of the append-only audit log.

Exports rows older than a cutoff as JSON lines, oldest first. It never deletes anything: a
command that could remove audit rows is a mutation path the runtime must never have. Purging
after an export is a documented, owner-run maintenance step
(https://authzai.dev/how-to/query-a-delegation-chain).
"""

from __future__ import annotations

import asyncio
import json
import uuid
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

import typer
from rich import print as rprint

from agentic_auth._extras import require_extra

# The CLI is installed by the `drift` extra, which has no database stack, and `agentic-auth`
# imports every command group to build its help. So the database is imported by the command
# that reads it, not by this module.
if TYPE_CHECKING:
    from agentic_auth.models import AuditDecision

audit_app = typer.Typer(help="Read and archive the append-only audit log")

EXIT_OK = 0
EXIT_ERROR = 2
EXPORT_BATCH = 1000


def _jsonable(value: Any) -> Any:
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, datetime):
        return value.isoformat()
    return value


def serialize(row: AuditDecision) -> dict[str, Any]:
    from agentic_auth.models import AuditDecision

    return {
        column.name: _jsonable(getattr(row, column.name))
        for column in AuditDecision.__table__.columns
    }


async def export_before(database_url: str, before: datetime, out: Path) -> int:
    """Write every row with ``ts < before`` to ``out``, oldest first. Returns the count.

    Pages on ``seq`` so a very large table never loads into memory at once.
    """
    from sqlalchemy import select
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from sqlalchemy.pool import NullPool

    from agentic_auth.models import AuditDecision

    engine = create_async_engine(database_url, poolclass=NullPool)
    count = 0
    try:
        async with async_sessionmaker(engine, expire_on_commit=False)() as db:
            with out.open("w", encoding="utf-8") as handle:
                last_seq = 0
                while True:
                    rows = (
                        (
                            await db.execute(
                                select(AuditDecision)
                                .where(AuditDecision.ts < before, AuditDecision.seq > last_seq)
                                .order_by(AuditDecision.seq)
                                .limit(EXPORT_BATCH)
                            )
                        )
                        .scalars()
                        .all()
                    )
                    if not rows:
                        break
                    for row in rows:
                        handle.write(json.dumps(serialize(row), sort_keys=True) + "\n")
                        count += 1
                    last_seq = rows[-1].seq
    finally:
        await engine.dispose()
    return count


def _parse_cutoff(raw: str) -> datetime | None:
    try:
        cutoff = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    return cutoff if cutoff.tzinfo is not None else None


@audit_app.command("export")
def export(
    before: str = typer.Option(
        ..., "--before", help="RFC 3339 cutoff; strictly older rows are exported"
    ),
    out: Path = typer.Option(..., "--out", help="Destination JSON-lines file"),
    database_url: str | None = typer.Option(
        None, "--database-url", help="Defaults to AGENTIC_AUTH_DATABASE_URL"
    ),
) -> None:
    """Export audit rows older than a cutoff. Read-only: never deletes."""
    cutoff = _parse_cutoff(before)
    if cutoff is None:
        rprint(f"[red]--before must be an RFC 3339 timestamp with a timezone, got {before!r}[/red]")
        raise typer.Exit(EXIT_ERROR)
    if not out.parent.is_dir():
        rprint(f"[red]cannot write {out}: directory {out.parent} does not exist[/red]")
        raise typer.Exit(EXIT_ERROR)

    require_extra("agentic-auth audit export", "server", "sqlalchemy", "asyncpg")
    from agentic_auth.config import get_settings

    try:
        count = asyncio.run(export_before(database_url or get_settings().database_url, cutoff, out))
    except Exception as exc:
        rprint(f"[red]export failed: {type(exc).__name__}[/red]")
        raise typer.Exit(EXIT_ERROR) from exc

    rprint(f"exported {count} audit rows older than {cutoff.isoformat()} to {out}")


@audit_app.command("import")
def import_(
    bundle: Path = typer.Argument(..., help="Export bundle from EmbeddedControlPlane.export"),
    database_url: str | None = typer.Option(
        None, "--database-url", help="Defaults to AGENTIC_AUTH_DATABASE_URL"
    ),
) -> None:
    """Append an embedded instance's decisions to imported_audit, apart from this
    deployment's own log. Re-running the same import adds nothing."""
    from agentic_auth.services.bundle_import import BundleError, read_bundle

    try:
        parsed = read_bundle(bundle)
    except (OSError, BundleError) as exc:
        rprint(f"[red]{exc}[/red]")
        raise typer.Exit(EXIT_ERROR) from exc

    require_extra("agentic-auth audit import", "server", "sqlalchemy", "asyncpg")
    from agentic_auth.config import get_settings

    try:
        result = asyncio.run(import_bundle(database_url or get_settings().database_url, parsed))
    except Exception as exc:
        rprint(f"[red]import failed: {type(exc).__name__}[/red]")
        raise typer.Exit(EXIT_ERROR) from exc
    rprint(
        f"imported {result.imported} decision(s) from a {parsed.header['source_deployment']} "
        f"deployment; {result.already_present} already present"
    )


async def import_bundle(database_url: str, bundle: Any) -> Any:
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from sqlalchemy.pool import NullPool

    from agentic_auth.services.bundle_import import import_audit

    engine = create_async_engine(database_url, poolclass=NullPool)
    try:
        async with async_sessionmaker(engine, expire_on_commit=False)() as db, db.begin():
            return await import_audit(db, bundle)
    finally:
        await engine.dispose()


@audit_app.command("tail")
def tail(
    after: str = typer.Option(
        "now", "--after", help="'start', 'now', or a position printed by a previous run"
    ),
    follow: bool = typer.Option(False, "--follow", "-f", help="Keep waiting for new rows"),
    poll: float = typer.Option(1.0, "--poll", help="Seconds between polls when caught up"),
    agent: str | None = typer.Option(None, "--agent"),
    outcome: str | None = typer.Option(None, "--outcome"),
    deny_reason: str | None = typer.Option(None, "--deny-reason"),
    target: str | None = typer.Option(None, "--target"),
    data_class: str | None = typer.Option(None, "--data-class"),
    policy_version: int | None = typer.Option(None, "--policy-version"),
    base_url: str = typer.Option("http://localhost:8000", "--url"),
    token: str = typer.Option(
        ..., "--token", envvar=["AGENTIC_AUTH_AUDIT_READ_TOKEN", "AGENTIC_AUTH_ADMIN_TOKEN"]
    ),
) -> None:
    """Print audit decisions as JSON lines, oldest first, without ever skipping one.

    Reads ``GET /v1/audit/decisions/feed``. On exit (including Ctrl-C) the position to resume
    from is printed to stderr as ``resume: <position>``; pass it back with ``--after``.
    """
    import sys

    from agentic_auth.sdk import AgenticAuthClient

    filters = {
        "agent": agent,
        "outcome": outcome,
        "deny_reason": deny_reason,
        "target": target,
        "data_class": data_class,
        "policy_version": None if policy_version is None else str(policy_version),
    }
    position = after

    async def _run() -> None:
        nonlocal position
        async with AgenticAuthClient(base_url, audit_token=token) as client:
            while True:
                page = await client.audit.feed(after=position, limit=200, **filters)
                for row in page["data"]:
                    sys.stdout.write(json.dumps(row, separators=(",", ":")) + "\n")
                sys.stdout.flush()
                position = page["page"]["next_after"]
                if page["page"]["caught_up"]:
                    if not follow:
                        return
                    await asyncio.sleep(poll)

    try:
        asyncio.run(_run())
    except KeyboardInterrupt:
        pass
    finally:
        typer.echo(f"resume: {position}", err=True)


@audit_app.command("summary")
def summary(
    since: str = typer.Option(..., "--since", help="ISO 8601 with a timezone"),
    until: str = typer.Option(..., "--until", help="ISO 8601 with a timezone"),
    base_url: str = typer.Option("http://localhost:8000", "--url"),
    token: str = typer.Option(
        ..., "--token", envvar=["AGENTIC_AUTH_AUDIT_READ_TOKEN", "AGENTIC_AUTH_ADMIN_TOKEN"]
    ),
) -> None:
    """Decisions, denials, and denials by reason for a window of at most 90 days."""
    from agentic_auth.sdk import AgenticAuthClient

    async def _run() -> dict[str, Any]:
        async with AgenticAuthClient(base_url, audit_token=token) as client:
            return await client.audit.summary(since=since, until=until)

    rprint(json.dumps(asyncio.run(_run()), indent=2))
