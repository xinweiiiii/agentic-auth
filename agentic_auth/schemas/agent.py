"""Request/response models for agent registration and reads."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict

from agentic_auth.schemas.manifest import AgentManifest, AgentName

ManifestStatus = Literal["reconciled", "needs_review", "rejected"]
# What an agent's newest manifest row can be. Includes "proposed": an agent whose newest row is
# a pending cold-start proposal used to make GET /v1/agents fail validation (fixed in 0.5.0).
LatestManifestStatus = Literal["reconciled", "needs_review", "rejected", "proposed"]
# Phase 4 identity state.
AgentStatus = Literal["registered", "enrolled", "quarantined", "revoked"]


class OverrideDecl(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str

    def validated_reason(self) -> str:
        if not self.reason.strip():
            raise ValueError("override.reason must not be empty")
        return self.reason


class AgentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: AgentName
    # Phase 5. Optional, because FR-5's "first-time agent with no declared manifest" has
    # to be registrable before it can be observed — the sandbox runs against an agent
    # id, so one must exist first. Omitting it creates the agent row and nothing else:
    # no manifest version, no compiled policy, and therefore no authority whatsoever.
    manifest: AgentManifest | None = None
    override: OverrideDecl | None = None


class AgentRegistered(BaseModel):
    agent_id: uuid.UUID
    manifest_version: int
    status: ManifestStatus


class AgentRead(BaseModel):
    id: uuid.UUID
    name: str
    status: AgentStatus
    principal_ref: str | None
    trust_anchor_version: int | None
    latest_manifest_version: int | None
    latest_status: LatestManifestStatus | None
    created_at: datetime


class AgentListItem(BaseModel):
    id: uuid.UUID
    name: str
    status: AgentStatus
    trust_anchor_version: int | None
    latest_manifest_version: int | None
    latest_status: LatestManifestStatus | None
