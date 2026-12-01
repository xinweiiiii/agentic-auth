"""0.5.0 only adds to the API (feature 013, SC-007).

``tests/fixtures/openapi-0.4.0.json`` is the published 0.4.0 description, frozen. Every
operation it lists must still exist, and every field of every schema it defines must still be
there with a compatible type. New operations, fields and enum values are allowed; nothing may
disappear or change type.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agentic_auth.main import create_app

OLD = json.loads((Path(__file__).parents[1] / "fixtures" / "openapi-0.4.0.json").read_text())
NEW = create_app().openapi()
METHODS = {"get", "post", "put", "patch", "delete"}


def _types(schema: dict[str, Any]) -> set[str]:
    if "type" in schema:
        t = schema["type"]
        return set(t) if isinstance(t, list) else {t}
    out: set[str] = set()
    for key in ("anyOf", "oneOf"):
        for sub in schema.get(key, []):
            out |= _types(sub)
    if "$ref" in schema:
        out.add(schema["$ref"])
    return out


def test_every_0_4_operation_still_exists() -> None:
    missing = [
        (m, p)
        for p, item in OLD["paths"].items()
        for m in item
        if m in METHODS and m not in NEW["paths"].get(p, {})
    ]
    assert not missing, missing


@pytest.mark.parametrize("name", sorted(OLD["components"]["schemas"]))
def test_every_0_4_schema_field_survives(name: str) -> None:
    old = OLD["components"]["schemas"][name]
    new = NEW["components"]["schemas"].get(name)
    assert new is not None, f"schema {name} disappeared"
    for field, spec in old.get("properties", {}).items():
        assert field in new.get("properties", {}), f"{name}.{field} disappeared"
        before, after = _types(spec), _types(new["properties"][field])
        assert before <= after or not before, f"{name}.{field}: {before} -> {after}"
    for value in old.get("enum", []):
        assert value in new.get("enum", []), f"{name}: enum value {value!r} disappeared"


def test_no_0_4_response_code_disappeared() -> None:
    gone = []
    for p, item in OLD["paths"].items():
        for m, op in item.items():
            if m not in METHODS:
                continue
            now = NEW["paths"][p][m].get("responses", {})
            gone += [(m, p, code) for code in op.get("responses", {}) if code not in now]
    assert not gone, gone
