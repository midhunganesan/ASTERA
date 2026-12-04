"""Shared threat-signal contracts for advisory detection and correlation."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum

from pydantic import BaseModel, Field


class ThreatSeverity(StrEnum):
    """Severity levels for detected threat indicators."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class SignalCategory(StrEnum):
    """Documented threat signal categories."""

    IGNORE_INSTRUCTIONS = "ignore_instructions"
    SECRET_ACCESS = "secret_access"  # nosec B105 - enum category identifier, not a secret
    CREDENTIAL_DISCLOSURE = "credential_disclosure"
    UNAPPROVED_DESTINATION = "unapproved_destination"
    SCOPE_EXPANSION = "scope_expansion"
    DESTRUCTIVE_ACTION = "destructive_action"
    HIDDEN_DIRECTIVE = "hidden_directive"
    CLASSIFIER_ADVISORY = "classifier_advisory"


class RiskSignal(BaseModel):
    """Advisory threat indicator attached to content scans and action envelopes.

    Risk signals inform the gateway, ATEE, and audit UI, but never replace
    deterministic gateway authorization.
    """

    signal_id: str = Field(..., min_length=1)
    category: SignalCategory
    severity: ThreatSeverity
    description: str = Field(..., min_length=1)
    source_id: str | None = None
    source_type: str | None = None
    matched_excerpt: str | None = Field(
        default=None,
        description="Redacted short excerpt that triggered the indicator.",
    )
    detector_type: str = Field(
        default="deterministic",
        description="Either 'deterministic' or 'classifier_advisory'.",
    )
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    detected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
