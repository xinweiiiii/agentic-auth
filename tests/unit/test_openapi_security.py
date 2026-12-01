"""The published API description must say which credential each operation needs, and the
running app must agree with it (feature 013, OSS-1).

Three checks, so the declaration cannot drift from behaviour:

1. Every operation's declared ``security`` equals what its auth dependencies imply.
2. An operation with no auth dependency must be on an explicit public list.
3. Calling every protected operation with no credential is refused with 401.
"""

from __future__ import annotations

import uuid

import httpx
import pytest

from agentic_auth.api import openapi_security
from agentic_auth.main import create_app

# Operations that take no bearer credential, on purpose. Adding one here is a decision
# that the route is safe to call anonymously (or carries its credential elsewhere).
PUBLIC = {
    ("GET", "/healthz"),
    ("GET", "/readyz"),
    ("GET", "/.well-known/jwks.json"),
    ("GET", "/.well-known/oauth-protected-resource"),
    ("GET", "/.well-known/oauth-authorization-server"),
    # RFC 8693: the subject and actor tokens are in the form body, not a bearer header.
    ("POST", "/v1/token/exchange"),
}


@pytest.fixture(scope="module")
def app():
    return create_app()


@pytest.fixture(scope="module")
def schema(app):
    return app.openapi()


def _operations(schema):
    for path, item in schema["paths"].items():
        for method, op in item.items():
            if method in {"get", "post", "put", "patch", "delete"}:
                yield method.upper(), path, op


def test_schemes_are_declared(schema):
    schemes = schema["components"]["securitySchemes"]
    for name in (
        "adminToken",
        "auditToken",
        "enrollToken",
        "consentToken",
        "humanIdToken",
        "hopToken",
    ):
        assert schemes[name]["type"] == "http" and schemes[name]["scheme"] == "bearer", name
    assert "security" not in schema, "no global requirement: each operation declares its own"


def test_every_operation_declares_security(schema):
    missing = [(m, p) for m, p, op in _operations(schema) if "security" not in op]
    assert not missing, f"operations without a declared credential: {missing}"


def test_unauthenticated_operations_are_exactly_the_public_list(schema):
    anonymous = {(m, p) for m, p, op in _operations(schema) if op["security"] == []}
    assert anonymous == {op for op in PUBLIC if op[1] in schema["paths"]}, (
        "a route with no auth dependency must be added to PUBLIC deliberately, "
        f"or given one: {sorted(anonymous ^ PUBLIC)}"
    )


def test_declared_security_matches_dependencies(app, schema):
    seen = 0
    for path, route in openapi_security.api_routes(app):
        if not route.include_in_schema:
            continue
        expected = openapi_security.security_for(route)
        for m in route.methods - {"HEAD"}:
            assert schema["paths"][path][m.lower()]["security"] == expected, (m, path)
            seen += 1
    assert seen > 20, "route walk found too few routes"


def test_admin_routes_do_not_list_the_reader_token(schema):
    op = schema["paths"]["/v1/manifests"]["post"]
    assert op["security"] == [{"adminToken": []}]


def test_reader_routes_accept_both(schema):
    op = schema["paths"]["/v1/audit/decisions"]["get"]
    assert {next(iter(r)) for r in op["security"]} == {"auditToken", "adminToken"}


def _concrete(path: str) -> str:
    out = []
    for part in path.split("/"):
        out.append(str(uuid.UUID(int=0)) if part.startswith("{") else part)
    return "/".join(out)


async def test_protected_operations_refuse_a_missing_credential(app, schema):
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://cp.test") as client:
        wrong = []
        for method, path, op in _operations(schema):
            if op["security"] == []:
                continue
            r = await client.request(method, _concrete(path), json={})
            if r.status_code != 401:
                wrong.append((method, path, r.status_code))
        assert not wrong, f"declared as protected but answered without a credential: {wrong}"
