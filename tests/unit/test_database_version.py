"""The control plane refuses PostgreSQL older than 13 (feature 013, audit feed)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from agentic_auth.main import UnsupportedDatabase, check_database_version


class _Session:
    def __init__(self, dialect: str, version: int | None) -> None:
        self.bind = SimpleNamespace(dialect=SimpleNamespace(name=dialect))
        self._version = version

    async def scalar(self, _stmt):  # noqa: ANN001
        return self._version


async def test_old_postgres_is_refused() -> None:
    with pytest.raises(UnsupportedDatabase, match="found 120015"):
        await check_database_version(_Session("postgresql", 120015))


@pytest.mark.parametrize(
    ("dialect", "version"), [("postgresql", 130000), ("postgresql", 160004), ("sqlite", None)]
)
async def test_supported_databases_pass(dialect: str, version: int | None) -> None:
    await check_database_version(_Session(dialect, version))
