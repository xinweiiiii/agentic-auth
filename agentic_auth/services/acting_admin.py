"""Who is acting when the admin token is used (feature 013, OSS-2).

Several people often share one admin credential through a tool or script. The optional
``Agentic-Auth-Acting-Admin`` header names the person a write is made for, so the record says
"Dana Ops" rather than "admin". It attributes; it never authorises. It is honoured only on a
request already authorised by the admin token (``agentic_auth.api.deps.acting_admin``), because
that holder is fully trusted anyway and is the only one entitled to say whom it acts for.

Format: ``<issuer>|<subject>|<display name>``. The issuer and subject identify the person
(they are what an OIDC-backed tool has to hand); the display name is for humans and need not be
unique.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass

from agentic_auth.errors import QueryValidationError

HEADER = "Agentic-Auth-Acting-Admin"
MAX_TOTAL = 512
MAX_ID_PART = 255
MAX_DISPLAY = 200
ANONYMOUS = "admin"  # what the record says when no acting person is named, as in 0.4


def _printable(value: str) -> bool:
    return all(unicodedata.category(ch)[0] != "C" for ch in value)


def _invalid(message: str) -> QueryValidationError:
    return QueryValidationError(message, [{"loc": ["header", HEADER], "msg": message}])


@dataclass(frozen=True)
class ActingAdmin:
    issuer: str
    subject: str
    display_name: str

    @property
    def subject_ref(self) -> str:
        return f"{self.issuer}|{self.subject}"

    @classmethod
    def parse(cls, raw: str) -> ActingAdmin:
        if len(raw) > MAX_TOTAL:
            raise _invalid(f"{HEADER} must be at most {MAX_TOTAL} characters")
        if not _printable(raw):
            raise _invalid(f"{HEADER} must not contain control characters")
        parts = [p.strip() for p in raw.split("|")]
        if len(parts) != 3:
            raise _invalid(f"{HEADER} must be '<issuer>|<subject>|<display name>'")
        issuer, subject, display = parts
        if not issuer or not subject or not display:
            raise _invalid(f"{HEADER} parts must not be empty")
        if len(issuer) > MAX_ID_PART or len(subject) > MAX_ID_PART:
            raise _invalid(f"{HEADER} issuer and subject must be at most {MAX_ID_PART} characters")
        if len(display) > MAX_DISPLAY:
            raise _invalid(f"{HEADER} display name must be at most {MAX_DISPLAY} characters")
        return cls(issuer=issuer, subject=subject, display_name=display)


def recorded_by(acting: ActingAdmin | None) -> tuple[str, str | None]:
    """``(display name, issuer|subject)`` to store, or ``("admin", None)`` when unnamed."""
    if acting is None:
        return ANONYMOUS, None
    return acting.display_name, acting.subject_ref
