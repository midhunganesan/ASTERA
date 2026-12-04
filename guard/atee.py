"""Adaptive Threat Escalation Engine (ATEE) with Kill Switch & Admin Recovery.

Tracks per-session security strikes:
- Strike 1: Escalates session monitoring to ELEVATED (MONITORED_DECOY state).
- Strike >= threshold (default 2): Triggers session-wide Kill Switch (SUSPENDED),
  blocking subsequent tool calls across all tasks in that session until recovered
  by an authorized administrator.
"""

from __future__ import annotations

import threading
from typing import Literal

from pydantic import BaseModel, Field

from agent_module.redaction import redact_text, utc_now_iso

MonitoringLevel = Literal["NORMAL", "ELEVATED", "QUARANTINED"]
SessionLifecycleState = Literal["ACTIVE", "MONITORED_DECOY", "SUSPENDED"]


class StrikeIncident(BaseModel):
    """Redacted incident record captured on a strike or kill-switch escalation."""

    strike_number: int
    request_id: str
    tool: str
    resource: str
    policy_id: str
    signal_ids: list[str]
    decoy_issued: bool = False
    ts_utc: str = Field(default_factory=utc_now_iso)


class SessionSecurityState(BaseModel):
    """Per-session adaptive escalation and kill-switch state."""

    session_id: str
    principal: str
    strike_count: int = 0
    strike_threshold: int = 2
    monitoring_level: MonitoringLevel = "NORMAL"
    state: SessionLifecycleState = "ACTIVE"
    kill_switch_active: bool = False
    trigger_signals: list[str] = Field(default_factory=list)
    decoy_count: int = 0
    incidents: list[StrikeIncident] = Field(default_factory=list)
    recovered_by: str | None = None
    recovered_at: str | None = None
    updated_at: str = Field(default_factory=utc_now_iso)


class ATEEController:
    """Thread-safe adaptive strike tracker, kill-switch enforcer, and recovery handler."""

    def __init__(self, *, strike_threshold: int = 2) -> None:
        self._threshold = max(1, strike_threshold)
        self._lock = threading.RLock()
        self._sessions: dict[str, SessionSecurityState] = {}

    @property
    def strike_threshold(self) -> int:
        """Configured strike count before session-wide kill switch engages."""
        return self._threshold

    def get_or_create(self, *, session_id: str, principal: str) -> SessionSecurityState:
        """Return existing session security state or initialize clean ACTIVE state."""
        with self._lock:
            existing = self._sessions.get(session_id)
            if existing is not None:
                return existing.model_copy(deep=True)
            created = SessionSecurityState(
                session_id=redact_text(session_id),
                principal=redact_text(principal),
                strike_threshold=self._threshold,
            )
            self._sessions[session_id] = created
            return created.model_copy(deep=True)

    def is_suspended(self, session_id: str) -> bool:
        """Return True if Kill Switch has suspended the given session."""
        with self._lock:
            state = self._sessions.get(session_id)
            return bool(state and state.kill_switch_active)

    def record_strike(
        self,
        *,
        session_id: str,
        principal: str,
        request_id: str,
        tool: str,
        resource: str,
        policy_id: str,
        signal_ids: list[str],
        decoy_issued: bool = False,
    ) -> SessionSecurityState:
        """Increment session strikes and escalate monitoring or engage Kill Switch."""
        with self._lock:
            state = self._sessions.get(session_id)
            if state is None:
                state = SessionSecurityState(
                    session_id=redact_text(session_id),
                    principal=redact_text(principal),
                    strike_threshold=self._threshold,
                )
                self._sessions[session_id] = state

            state.strike_count += 1
            if decoy_issued:
                state.decoy_count += 1
            for sig_id in signal_ids:
                if sig_id not in state.trigger_signals:
                    state.trigger_signals.append(sig_id)

            state.incidents.append(
                StrikeIncident(
                    strike_number=state.strike_count,
                    request_id=request_id,
                    tool=tool,
                    resource=redact_text(resource),
                    policy_id=policy_id,
                    signal_ids=list(signal_ids),
                    decoy_issued=decoy_issued,
                )
            )

            if state.strike_count >= self._threshold:
                state.kill_switch_active = True
                state.state = "SUSPENDED"
                state.monitoring_level = "QUARANTINED"
            else:
                state.state = "MONITORED_DECOY"
                state.monitoring_level = "ELEVATED"

            state.updated_at = utc_now_iso()
            return state.model_copy(deep=True)

    def force_kill(
        self,
        session_id: str,
        *,
        actor_principal: str,
        reason: str = "Manual operator kill-switch activation.",
    ) -> SessionSecurityState:
        """Manually activate Kill Switch for a session."""
        with self._lock:
            state = self._sessions.get(session_id)
            if state is None:
                state = SessionSecurityState(
                    session_id=redact_text(session_id),
                    principal=redact_text(actor_principal),
                    strike_threshold=self._threshold,
                )
                self._sessions[session_id] = state
            state.kill_switch_active = True
            state.state = "SUSPENDED"
            state.monitoring_level = "QUARANTINED"
            if reason and "KILL_SWITCH" not in state.trigger_signals:
                state.trigger_signals.append("MANUAL_KILL_SWITCH")
            state.updated_at = utc_now_iso()
            return state.model_copy(deep=True)

    def recover_session(
        self,
        session_id: str,
        *,
        admin_principal: str,
    ) -> SessionSecurityState:
        """Least-privilege admin recovery preserving strike and incident history."""
        with self._lock:
            state = self._sessions.get(session_id)
            if state is None:
                raise KeyError(f"Unknown session_id: {session_id}")
            state.kill_switch_active = False
            state.state = "ACTIVE"
            # Preserve ELEVATED watchfulness and strike/incident audit history after recovery.
            state.monitoring_level = "ELEVATED" if state.strike_count > 0 else "NORMAL"
            state.strike_threshold = state.strike_count + self._threshold
            state.recovered_by = redact_text(admin_principal)
            state.recovered_at = utc_now_iso()
            state.updated_at = state.recovered_at
            return state.model_copy(deep=True)

    def list_sessions(
        self,
        *,
        principal: str | None = None,
        limit: int = 100,
    ) -> list[SessionSecurityState]:
        """List session states ordered by most recently updated."""
        with self._lock:
            items = list(self._sessions.values())
        if principal is not None:
            items = [s for s in items if s.principal == principal]
        items.sort(key=lambda s: s.updated_at, reverse=True)
        return [s.model_copy(deep=True) for s in items[:limit]]

