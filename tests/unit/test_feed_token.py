"""Feed positions: opaque, round-trippable, ordered by (txid, seq) (feature 013, OSS-3)."""

from __future__ import annotations

import pytest

from agentic_auth.errors import QueryValidationError
from agentic_auth.services.audit_feed import NOW, START, FeedPosition, parse_after


@pytest.mark.parametrize(("txid", "seq"), [(0, 1), (2**40, 2**40), (2**62, 1), (-1, -1)])
def test_round_trip(txid: int, seq: int) -> None:
    pos = FeedPosition(txid, seq)
    token = pos.encode()
    assert token.startswith("f1.")
    assert FeedPosition.decode(token) == pos


def test_sentinels() -> None:
    assert parse_after(None) == START
    assert parse_after("start") == START
    assert parse_after("now") is NOW
    token = FeedPosition(5, 9).encode()
    assert parse_after(token) == FeedPosition(5, 9)


@pytest.mark.parametrize("bad", ["", "f1.", "f2.AAAA", "garbage", "f1.!!!", "f1.AAAA"])
def test_garbage_is_refused(bad: str) -> None:
    with pytest.raises(QueryValidationError) as exc:
        parse_after(bad)
    assert exc.value.details["fields"][0]["loc"] == ["query", "after"]


def test_positions_order_by_txid_then_seq() -> None:
    assert FeedPosition(1, 99) < FeedPosition(2, 1) < FeedPosition(2, 2)
