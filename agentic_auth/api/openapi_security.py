"""Per-operation credentials in the published API description (feature 013, OSS-1).

Routes check credentials in plain dependencies (``require_admin`` and friends), not through
FastAPI's ``Security()``, so ``app.openapi()`` would otherwise say nothing about who may call
what. This module derives each operation's ``security`` from the auth dependencies the route
actually runs, so the description cannot drift from the code. ``tests/unit/
test_openapi_security.py`` holds the two together and fails on any route the map misses.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any

from fastapi import FastAPI
from fastapi.dependencies.models import Dependant
from fastapi.openapi.utils import get_openapi
from fastapi.routing import APIRoute

from agentic_auth.api import deps


def _bearer(description: str) -> dict[str, str]:
    return {"type": "http", "scheme": "bearer", "description": description}


SCHEMES: dict[str, dict[str, str]] = {
    "adminToken": _bearer(
        "AGENTIC_AUTH_ADMIN_TOKEN. Registers manifests, decides proposals, revokes agents, and "
        "is accepted everywhere a narrower token is."
    ),
    "auditToken": _bearer(
        "AGENTIC_AUTH_AUDIT_READ_TOKEN. Read-only: audit, decisions, identity material."
    ),
    "enrollToken": _bearer("AGENTIC_AUTH_ENROLL_TOKEN. Begins and completes agent enrolment."),
    "consentToken": _bearer(
        "AGENTIC_AUTH_CONSENT_TOKEN. Starts sessions on behalf of users a proxy has validated."
    ),
    "humanIdToken": _bearer(
        "An ID token from the configured human identity provider. Approves step-up consent. "
        "Where no human IdP is configured, the admin token stands in."
    ),
    "hopToken": _bearer("An SDK-issued hop token for the current hop of a delegation chain."),
}


def _either(*names: str) -> list[dict[str, list[str]]]:
    return [{name: []} for name in names]


DEPENDENCY_SECURITY: dict[Callable[..., Any], list[dict[str, list[str]]]] = {
    deps.require_admin: _either("adminToken"),
    deps.require_audit_reader: _either("auditToken", "adminToken"),
    deps.require_identity_reader: _either("auditToken", "adminToken"),
    deps.require_enroller: _either("enrollToken", "adminToken"),
    deps.require_consenter: _either("consentToken", "adminToken"),
    deps.require_consenting_human: _either("humanIdToken", "adminToken"),
    deps.presented_token: _either("hopToken"),
}


def _calls(dependant: Dependant) -> Iterator[Callable[..., Any]]:
    for sub in dependant.dependencies:
        if sub.call is not None:
            yield sub.call
        yield from _calls(sub)


def security_for(route: APIRoute) -> list[dict[str, list[str]]]:
    """The requirement a route actually enforces. ``[]`` when it runs no auth dependency.

    A route running more than one auth dependency must satisfy all of them; none does today,
    and the first one found wins so the declaration stays a simple list of alternatives.
    """
    for call in _calls(route.dependant):
        if call in DEPENDENCY_SECURITY:
            return DEPENDENCY_SECURITY[call]
    return []


def api_routes(app: FastAPI) -> Iterator[tuple[str, APIRoute]]:
    """Every APIRoute with its full path. Included routers may be wrapped lazily
    (FastAPI keeps the original router on ``original_router``), so walk into them."""

    def walk(routes: list[Any], prefix: str) -> Iterator[tuple[str, APIRoute]]:
        for r in routes:
            if isinstance(r, APIRoute):
                yield prefix + r.path_format, r
            inner = getattr(r, "original_router", None)
            if inner is not None:
                yield from walk(inner.routes, prefix + (getattr(r, "prefix", "") or ""))

    yield from walk(list(app.routes), "")


def build_schema(app: FastAPI) -> dict[str, Any]:
    schema = get_openapi(
        title=app.title, version=app.version, description=app.description, routes=app.routes
    )
    schema.setdefault("components", {}).setdefault("securitySchemes", {}).update(SCHEMES)
    for path, route in api_routes(app):
        if not route.include_in_schema:
            continue
        item = schema["paths"].get(path)
        if item is None:
            continue
        security = security_for(route)
        for method in (route.methods or set()) - {"HEAD"}:
            op = item.get(method.lower())
            if op is not None:
                op["security"] = security
    return schema


def install(app: FastAPI) -> None:
    def openapi() -> dict[str, Any]:
        if app.openapi_schema is None:
            app.openapi_schema = build_schema(app)
        return app.openapi_schema

    app.openapi = openapi  # type: ignore[method-assign]
