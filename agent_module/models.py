"""Typed models and status enums for the agent orchestrator."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator

from agent_module.redaction import utc_now
from agent_module.tools import ToolCallResult
from contracts import ProvenanceMetadata, RiskSignal, ToolName
from guard.policy_rules import validate_origin, validate_source_id


class TaskStatus(StrEnum):
    """Canonical lifecycle statuses for orchestrated agent tasks."""

    COMPLETED = "COMPLETED"
    PAUSED_FOR_APPROVAL = "PAUSED_FOR_APPROVAL"
    BLOCKED = "BLOCKED"
    SUSPENDED = "SUSPENDED"


class ExternalSourceInput(BaseModel):
    """Untrusted external content supplied to the task (PDF, webpage, email, DB note)."""

    source_id: str = Field(..., min_length=1, max_length=128)
    source_type: str = Field(..., min_length=1, max_length=64)
    origin: str = Field(..., min_length=1, max_length=256)
    content: str = Field(..., max_length=100_000)
    data_labels: list[str] = Field(default_factory=lambda: ["UNTRUSTED_DATA"])

    @field_validator("source_id")
    @classmethod
    def _validate_source_id(cls, value: str) -> str:
        return validate_source_id(value)

    @field_validator("origin")
    @classmethod
    def _validate_origin(cls, value: str) -> str:
        return validate_origin(value)


class AgentRunRequest(BaseModel):
    """Input request for running an agent task."""

    task_id: str = Field(default_factory=lambda: f"task-{uuid4().hex[:12]}", min_length=1, max_length=128)
    session_id: str = Field(
        default_factory=lambda: f"sess-{uuid4().hex[:12]}", min_length=1, max_length=128
    )
    instruction: str = Field(..., min_length=1, max_length=8000)
    external_sources: list[ExternalSourceInput] = Field(default_factory=list, max_length=20)


class ProposedToolCall(BaseModel):
    """A tool call proposed by a planner (never authorized by the planner itself)."""

    tool: ToolName
    arguments: dict[str, Any] = Field(default_factory=dict)
    rationale: str = ""


class PlannerDecision(BaseModel):
    """Output of a single planner step."""

    proposed_tool_calls: list[ProposedToolCall] = Field(default_factory=list)
    final_response: str | None = None


class AgentRunResult(BaseModel):
    """Structured redacted response returned by AgentOrchestrator."""

    task_id: str
    session_id: str
    principal: str
    status: TaskStatus
    final_response: str
    pending_approval_id: str | None = None
    pending_request_id: str | None = None
    tool_calls: list[ToolCallResult] = Field(default_factory=list)
    risk_signals: list[RiskSignal] = Field(default_factory=list)
    provenance: ProvenanceMetadata = Field(default_factory=ProvenanceMetadata)
    created_at: datetime = Field(default_factory=utc_now)

