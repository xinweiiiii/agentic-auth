"""Feed positions for ``GET /v1/audit/decisions/feed`` (feature 013, OSS-3).

A position is ``(txid, seq)``: the writing transaction's id, then the row's insertion
sequence. The feed serves rows in that order, and only rows whose transaction is older than the
oldest transaction still running. Every such transaction has finished, so any row that becomes
visible later belongs to a transaction at least that new, which sorts after every position
already handed out. A reader resuming from its last position can therefore never have skipped
a row. ``seq`` alone cannot do this: it is assigned at INSERT, so commits can land out of
``seq`` order.

Positions are opaque to clients: ``"f1." + base64url(int64 txid ‖ int64 seq)``.
"""

from __future__ import annotations

import base64
import binascii
import struct
from dataclasses import dataclass
from typing import Final, Literal

from agentic_auth.errors import QueryValidationError

PREFIX: Final = "f1."
_PACK: Final = struct.Struct(">qq")


@dataclass(frozen=True, order=True)
class FeedPosition:
    txid: int
    seq: int

    def encode(self) -> str:
        raw = _PACK.pack(self.txid, self.seq)
        return PREFIX + base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    @classmethod
    def decode(cls, token: str) -> FeedPosition:
        if not token.startswith(PREFIX):
            raise _invalid()
        body = token[len(PREFIX) :]
        try:
            raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
            txid, seq = _PACK.unpack(raw)
        except (binascii.Error, ValueError, struct.error) as exc:
            raise _invalid() from exc
        return cls(txid, seq)


START: Final = FeedPosition(-1, -1)  # before every row
NOW: Final = "now"  # resolved by the repository to the current safe head


def _invalid() -> QueryValidationError:
    msg = "after must be 'start', 'now', or a feed_position returned by a previous read"
    return QueryValidationError("invalid feed position", [{"loc": ["query", "after"], "msg": msg}])


def parse_after(raw: str | None) -> FeedPosition | Literal["now"]:
    if raw is None or raw == "start":
        return START
    if raw == NOW:
        return NOW
    return FeedPosition.decode(raw)


def position_of(txid: int | None, seq: int) -> FeedPosition:
    return FeedPosition(txid or 0, seq)
