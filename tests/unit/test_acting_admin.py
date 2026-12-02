"""The acting-person value on admin writes (feature 013, OSS-2)."""

from __future__ import annotations

import pytest

from agentic_auth.errors import QueryValidationError
from agentic_auth.services.acting_admin import HEADER, ActingAdmin


def test_parses_the_three_parts() -> None:
    a = ActingAdmin.parse("https://idp.example|u42|Dana Ops")
    assert (a.issuer, a.subject, a.display_name) == ("https://idp.example", "u42", "Dana Ops")
    assert a.subject_ref == "https://idp.example|u42"


def test_trims_whitespace_around_each_part() -> None:
    a = ActingAdmin.parse("  https://idp | u42 |  Dana Ops ")
    assert (a.issuer, a.subject, a.display_name) == ("https://idp", "u42", "Dana Ops")


def test_unicode_names_are_allowed() -> None:
    assert ActingAdmin.parse("iss|s|Zoë Müller 王").display_name == "Zoë Müller 王"


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "only-one",
        "two|parts",
        "four|parts|are|too-many",  # a '|' in the display name is not allowed
        "|sub|name",
        "iss||name",
        "iss|sub|",
        "iss|sub|line\nbreak",
        "iss|sub|nul\x00",
        "iss\t|sub|name",
        "i" * 256 + "|sub|name",
        "iss|" + "s" * 256 + "|name",
        "iss|sub|" + "n" * 201,
    ],
)
def test_malformed_values_are_refused(raw: str) -> None:
    with pytest.raises(QueryValidationError) as exc:
        ActingAdmin.parse(raw)
    assert exc.value.details == {"fields": [{"loc": ["header", HEADER], "msg": exc.value.message}]}


def test_total_length_is_capped_at_512() -> None:
    raw = "i" * 255 + "|" + "s" * 255 + "|" + "n"  # 513 characters
    with pytest.raises(QueryValidationError):
        ActingAdmin.parse(raw)
