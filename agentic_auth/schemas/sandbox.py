"""Cold-start schemas — see ``contracts/coldstart.openapi.yaml``."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

MIN_RUN_DEADLINE = 10
MAX_RUN_DEADLINE = 3600
MAX_MOCK_TOOLS = 64


class SandboxStart(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scope: str = Field(
        min_length=1,
        max_length=255,
        description="The synthetic all-allow scope this run is driven under.",
    )
    deadline_seconds: int | None = Field(
        default=None,
        ge=MIN_RUN_DEADLINE,
        le=MAX_RUN_DEADLINE,
        description=(
            "The run ends here whether or not the agent stopped, and the proposal "
            "covers what was observed up to that point (FR-033)."
        ),
    )
    mock_tools: list[str] = Field(
        default_factory=list,
        max_length=MAX_MOCK_TOOLS,
        description=(
            "Tool refs the sandbox exposes. Every one is backed by a recorder that "
            "performs nothing; a ref not listed here is unreachable from the sandbox, "
            "which is what bounds the risk of observing an unknown agent."
        ),
    )


class ObservedRead(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tools: list[str] = Field(default_factory=list)
    data_classes: list[str] = Field(default_factory=list)
    downstream_agents: list[str] = Field(default_factory=list)
    deepest_chain: int = 1


class SandboxRunRead(BaseModel):
    model_config = ConfigDict(extra="forbid", from_attributes=True)

    id: uuid.UUID
    agent_id: uuid.UUID
    status: Literal["running", "completed", "deadline_exceeded", "failed"]
    scope: str
    started_at: datetime
    deadline_at: datetime
    ended_at: datetime | None = None
    recorder_errors: int = Field(
        default=0,
        description=(
            "Events the recorder could not write. Non-zero means observation was "
            "incomplete, so the proposal may be narrower than the agent's real "
            "behaviour — and the proposal says so rather than under-declaring quietly."
        ),
    )
    observed: ObservedRead | None = None


class SandboxRunListItem(BaseModel):
    model_config = ConfigDict(extra="forbid", from_attributes=True)

    id: uuid.UUID
    status: str
    started_at: datetime
    ended_at: datetime | None = None


class SandboxRunPage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    data: list[SandboxRunListItem]
    next_cursor: str | None = None


class ProposedManifestRead(BaseModel):
    model_config = ConfigDict(extra="forbid")

    manifest_id: uuid.UUID
    agent_id: uuid.UUID
    run_id: uuid.UUID
    # "proposed" until decided (the only value before 0.5.0), then how it was decided.
    status: Literal["proposed", "ratified", "rejected"]
    doc: dict[str, Any]
    covers_no_behaviour: bool = Field(
        description=(
            "The run reached no tools at all. Marked rather than presented as a "
            "complete manifest, because an empty manifest and 'we watched and saw "
            "nothing' are the same document and completely different facts (FR-041)."
        )
    )
    # 0.5.0. Who decided, when, and why; all null while the proposal is pending.
    ratified_by: str | None = None
    ratified_by_subject: str | None = None
    ratified_at: datetime | None = None
    rejected_by: str | None = None
    rejected_by_subject: str | None = None
    rejected_at: datetime | None = None
    decision_note: str | None = None


class RatifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: uuid.UUID
    doc: dict[str, Any] | None = Field(
        default=None,
        description=(
            "The administrator's edited document. Omitted means 'ratify as generated'. "
            "Present means THIS is what gets pinned — what was approved, not what was "
            "proposed (FR-039)."
        ),
    )
    note: str | None = Field(default=None, max_length=1024)


__all__ = [
    "MAX_MOCK_TOOLS",
    "MAX_RUN_DEADLINE",
    "MIN_RUN_DEADLINE",
    "ObservedRead",
    "ProposedManifestRead",
    "RatifyRequest",
    "SandboxRunListItem",
    "SandboxRunPage",
    "SandboxRunRead",
    "SandboxStart",
]


class RejectRequest(BaseModel):
    """Turn a proposal down (0.5.0). The note is required: a refusal with no reason is no use
    to whoever has to fix the agent or run the sandbox again."""

    model_config = ConfigDict(extra="forbid")

    run_id: uuid.UUID
    note: str = Field(min_length=1, max_length=1024)

    @field_validator("note")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("a note is required to reject a proposal")
        return value


class RejectOutcome(BaseModel):
    model_config = ConfigDict(extra="forbid")

    manifest_id: uuid.UUID
    agent_id: uuid.UUID
    run_id: uuid.UUID
    version: int
    status: Literal["rejected"]
    rejected_by: str
    rejected_by_subject: str | None
    rejected_at: datetime
    note: str


class ProposalListItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    manifest_id: uuid.UUID
    agent_id: uuid.UUID
    agent_name: str
    run_id: uuid.UUID
    version: int
    status: Literal["proposed", "ratified", "rejected"]
    covers_no_behaviour: bool
    created_at: datetime
    decided_by: str | None
    decided_by_subject: str | None
    decided_at: datetime | None
    note: str | None


class ProposalPageInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    next_cursor: str | None
    limit: int


class ProposalPage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    data: list[ProposalListItem]
    page: ProposalPageInfo
