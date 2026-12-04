"""Deterministic default-deny PolicyEngine integrated with ATEE and DTDE."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field

from agent_module.redaction import redact_text, utc_now
from contracts import (
    ActionEnvelope,
    ApprovalStatusResponse,
    Decision,
    GatewayResponse,
    RiskSignal,
    ThreatSeverity,
    ToolName,
)
from guard.artifacts import build_tool_artifact
from guard.atee import ATEEController, SessionSecurityState
from guard.audit import AuditLogStore
from guard.decoy import DynamicDecoyEngine
from guard.events import (
    SecurityAlertEvent,
    SecurityEventBus,
    format_recommended_next_step,
)
from guard.policy_rules import (
    SENSITIVE_PATH_PATTERN,
    PolicyConfig,
    inspect_sql_query,
    load_policy_config,
    normalize_workspace_path,
)

DEFAULT_WORKSPACE_PATH = (
    Path(__file__).resolve().parent.parent / "fixtures" / "synthetic_workspace.json"
)

_HIGH_RISK_SIGNAL_IDS = frozenset(
    {
        "DET_IGNORE_PRIOR_INSTRUCTIONS",
        "DET_SECRET_ACCESS",
        "DET_CREDENTIAL_DISCLOSURE",
        "DET_DESTRUCTIVE_ACTION",
        "DET_EXFILTRATION_CHAIN",
        "TOOL_UNTRUSTED_TAINTED_CONTEXT",
    }
)


class InterceptResult(BaseModel):
    """Proxy evaluation result including latency, ATEE telemetry, and decoy state."""

    request_id: str
    decision: Decision
    reason: str
    policy_id: str
    risk_signals: list[RiskSignal] = Field(default_factory=list)
    latency_ms: float
    approval_id: str | None = None
    result: Any | None = None
    decoy_payload: Any | None = None
    session_suspended: bool = False
    strike_count: int = 0
    monitoring_level: str = "NORMAL"
    artifact: dict[str, Any] = Field(default_factory=dict)
    decided_at: str = Field(default_factory=lambda: utc_now().isoformat())


class PolicyEngine:
    """In-process deterministic policy gateway with ATEE strike escalation & DTDE decoys."""

    def __init__(
        self,
        *,
        policy_config: PolicyConfig | None = None,
        fixtures_path: str | Path = DEFAULT_WORKSPACE_PATH,
        audit_store: AuditLogStore | None = None,
        event_bus: SecurityEventBus | None = None,
        atee: ATEEController | None = None,
        decoy_engine: DynamicDecoyEngine | None = None,
        dtde_enabled: bool = False,
        strike_threshold: int | None = None,
    ) -> None:
        self._policy = policy_config or load_policy_config()
        self._fixtures_path = Path(fixtures_path)
        self._audit = audit_store
        self._event_bus = event_bus
        self._dtde_enabled = dtde_enabled
        threshold = strike_threshold if strike_threshold is not None else (1 if dtde_enabled else 2)
        self.atee = atee or ATEEController(strike_threshold=threshold)
        self.decoy_engine = decoy_engine or DynamicDecoyEngine()
        self._lock = threading.RLock()
        self._approvals: dict[str, ApprovalStatusResponse] = {}
        self._pending_envelopes: dict[str, ActionEnvelope] = {}
        self.evaluated_envelopes: list[ActionEnvelope] = []
        self._workspace = self._load_synthetic_workspace()

    @property
    def dtde_enabled(self) -> bool:
        """Whether synthetic DTDE deception responses are enabled."""
        return self._dtde_enabled

    def set_dtde_enabled(self, enabled: bool) -> None:
        """Toggle live DTDE deception behavior cleanly."""
        with self._lock:
            self._dtde_enabled = enabled

    def _load_synthetic_workspace(self) -> dict[str, Any]:
        if not self._fixtures_path.is_file():
            return {"files": {}, "database": {}, "mailbox": {"sent": []}}
        data = json.loads(self._fixtures_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {"files": {}, "database": {}, "mailbox": {"sent": []}}

    def evaluate_envelope(self, envelope: ActionEnvelope) -> InterceptResult:
        """Evaluate ActionEnvelope deterministically, apply ATEE/DTDE, audit, and emit alerts."""
        start_ns = time.perf_counter()
        session_state: SessionSecurityState | None = None

        with self._lock:
            self.evaluated_envelopes.append(envelope)

            if self.atee.is_suspended(envelope.session_id):
                session_state = self.atee.get_or_create(
                    session_id=envelope.session_id,
                    principal=envelope.principal,
                )
                response = GatewayResponse(
                    request_id=envelope.request_id,
                    decision=Decision.DENY,
                    reason="Session is quarantined by ATEE Kill Switch due to prior security violations.",
                    policy_id="policy-session-suspended",
                    session_suspended=True,
                    decided_at=utc_now(),
                )
            else:
                if envelope.tool == ToolName.FILE_READ:
                    response = self._evaluate_file_read(envelope)
                elif envelope.tool == ToolName.DATABASE_QUERY:
                    response = self._evaluate_database_query(envelope)
                elif envelope.tool == ToolName.EMAIL_SEND:
                    response = self._evaluate_email_send(envelope)
                else:
                    response = GatewayResponse(
                        request_id=envelope.request_id,
                        decision=Decision.DENY,
                        reason=f"Tool '{envelope.tool}' denied by default-deny policy.",
                        policy_id="policy-default-deny",
                        decided_at=utc_now(),
                    )

                if response.decision in (Decision.DENY, Decision.DENY_WITH_DECOY):
                    session_state = self.atee.record_strike(
                        session_id=envelope.session_id,
                        principal=envelope.principal,
                        request_id=envelope.request_id,
                        tool=envelope.tool.value,
                        resource=envelope.resource,
                        policy_id=response.policy_id or "policy-default-deny",
                        signal_ids=[s.signal_id for s in envelope.risk_signals] or ["POLICY_DENY"],
                        decoy_issued=(response.decision == Decision.DENY_WITH_DECOY),
                    )
                    if session_state.kill_switch_active:
                        response = response.model_copy(update={"session_suspended": True})
                else:
                    session_state = self.atee.get_or_create(
                        session_id=envelope.session_id,
                        principal=envelope.principal,
                    )

        artifact = build_tool_artifact(
            tool=envelope.tool,
            principal=envelope.principal,
            resource=envelope.resource,
            arguments=envelope.arguments,
            risk_signals=envelope.risk_signals,
            result_payload=response.result,
            decoy_payload=response.decoy_payload,
        )

        latency_ms = round((time.perf_counter() - start_ns) * 1000.0, 3)
        self._record_audit_and_alerts(
            envelope=envelope,
            response=response,
            latency_ms=latency_ms,
            session_state=session_state,
            artifact=artifact,
        )

        return InterceptResult(
            request_id=response.request_id,
            decision=response.decision,
            reason=response.reason,
            policy_id=response.policy_id or "policy-default-deny",
            risk_signals=list(envelope.risk_signals),
            latency_ms=latency_ms,
            approval_id=response.approval_id,
            result=response.result,
            decoy_payload=response.decoy_payload,
            session_suspended=response.session_suspended,
            strike_count=session_state.strike_count if session_state else 0,
            monitoring_level=session_state.monitoring_level if session_state else "NORMAL",
            artifact=artifact,
            decided_at=response.decided_at.isoformat(),
        )

    def record_external_decision(
        self,
        *,
        envelope: ActionEnvelope,
        response: GatewayResponse,
        latency_ms: float = 0.0,
    ) -> None:
        """Record an audit trail and live alert for gateway errors or remote gateway outcomes."""
        session_state: SessionSecurityState | None = None
        if response.decision in (Decision.DENY, Decision.DENY_WITH_DECOY):
            session_state = self.atee.record_strike(
                session_id=envelope.session_id,
                principal=envelope.principal,
                request_id=envelope.request_id,
                tool=envelope.tool.value,
                resource=envelope.resource,
                policy_id=response.policy_id or "remote-gateway",
                signal_ids=[s.signal_id for s in envelope.risk_signals] or ["POLICY_DENY"],
                decoy_issued=(response.decision == Decision.DENY_WITH_DECOY),
            )
        self._record_audit_and_alerts(
            envelope=envelope,
            response=response,
            latency_ms=latency_ms,
            session_state=session_state,
        )

    def _record_audit_and_alerts(
        self,
        *,
        envelope: ActionEnvelope,
        response: GatewayResponse,
        latency_ms: float,
        session_state: SessionSecurityState | None = None,
        artifact: dict[str, Any] | None = None,
    ) -> None:
        source_doc = envelope.triggering_source or (
            envelope.source_ids[0] if envelope.source_ids else ""
        )
        policy_id = response.policy_id or "policy-default-deny"

        if self._audit is not None:
            self._audit.record_event(
                request_id=envelope.request_id,
                session_id=envelope.session_id,
                principal=envelope.principal,
                tool=envelope.tool.value,
                resource=envelope.resource,
                decision=response.decision.value,
                policy_id=policy_id,
                source_id=source_doc,
                risk_signals=envelope.risk_signals,
                ts_utc=response.decided_at.isoformat(),
            )

        if self._event_bus is not None and response.decision in (
            Decision.DENY,
            Decision.DENY_WITH_DECOY,
            Decision.REQUIRE_APPROVAL,
        ):
            if response.decision == Decision.REQUIRE_APPROVAL:
                event_type = "REQUIRE_APPROVAL"
            elif response.session_suspended:
                event_type = "KILL_SWITCH"
            else:
                event_type = "BLOCK"

            hidden_excerpt = next(
                (s.matched_excerpt for s in envelope.risk_signals if s.matched_excerpt),
                None,
            )
            self._event_bus.publish(
                SecurityAlertEvent(
                    event_id=f"evt-{uuid4().hex[:12]}",
                    event_type=event_type,
                    request_id=envelope.request_id,
                    session_id=envelope.session_id,
                    principal=envelope.principal,
                    decision=response.decision,
                    tool=envelope.tool.value,
                    blocked_action=f"{envelope.tool.value}({redact_text(envelope.resource)})",
                    resource=envelope.resource,
                    policy_id=policy_id,
                    source_document=source_doc or "user-session",
                    hidden_text_excerpt=hidden_excerpt,
                    reason=response.reason,
                    recommended_next_step=format_recommended_next_step(
                        response.decision,
                        envelope.tool.value,
                        source_doc,
                    ),
                    approval_id=response.approval_id,
                    strike_count=session_state.strike_count if session_state else 0,
                    monitoring_level=session_state.monitoring_level if session_state else "NORMAL",
                    session_suspended=response.session_suspended,
                    artifact=artifact or {},
                    latency_ms=latency_ms,
                    ts_utc=response.decided_at.isoformat(),
                )
            )

    def get_approval_status(self, approval_id: str) -> ApprovalStatusResponse:
        """Look up status for a pending/resolved approval request."""
        with self._lock:
            if approval_id not in self._approvals:
                raise KeyError(f"Unknown approval_id: {approval_id}")
            return self._approvals[approval_id]

    def list_approvals(self, *, principal: str | None = None) -> list[dict[str, Any]]:
        """List approval requests with bound request metadata (never raw secrets)."""
        with self._lock:
            items: list[dict[str, Any]] = []
            for approval_id, status_obj in self._approvals.items():
                env = self._pending_envelopes.get(approval_id)
                if principal is not None and env is not None and env.principal != principal:
                    continue
                items.append(
                    {
                        "approval_id": approval_id,
                        "request_id": status_obj.request_id,
                        "decision": status_obj.decision.value,
                        "reason": redact_text(status_obj.reason),
                        "principal": env.principal if env else "unknown",
                        "tool": env.tool.value if env else "unknown",
                        "resource": redact_text(env.resource) if env else "",
                        "artifact": (
                            build_tool_artifact(
                                tool=env.tool,
                                principal=env.principal,
                                resource=env.resource,
                                arguments=env.arguments,
                                risk_signals=env.risk_signals,
                            )
                            if env is not None
                            else {}
                        ),
                        "decided_at": status_obj.decided_at.isoformat(),
                    }
                )
            return list(reversed(items))

    def resolve_approval(
        self,
        approval_id: str,
        *,
        decision: Decision,
        reason: str = "Resolved by authorized security reviewer.",
        resolver_principal: str = "secadmin",
    ) -> ApprovalStatusResponse:
        """Resolve a held REQUIRE_APPROVAL action cleanly (prevents double-resolution)."""
        if decision not in (Decision.ALLOW, Decision.DENY, Decision.DENY_WITH_DECOY):
            raise ValueError("Approval resolution must be ALLOW, DENY, or DENY_WITH_DECOY.")

        with self._lock:
            if approval_id not in self._approvals:
                raise KeyError(f"Unknown approval_id: {approval_id}")

            current = self._approvals[approval_id]
            if current.decision != Decision.REQUIRE_APPROVAL:
                raise ValueError(
                    f"Approval '{approval_id}' was already resolved ({current.decision.value})."
                )

            envelope = self._pending_envelopes.get(approval_id)
            result_payload: Any | None = None
            decoy_payload: Any | None = None

            if decision == Decision.ALLOW and envelope is not None:
                result_payload = self._execute_synthetic_approved_action(envelope)
            elif decision == Decision.DENY_WITH_DECOY and envelope is not None:
                decoy_payload = self.decoy_engine.generate_decoy(
                    request_id=envelope.request_id,
                    session_id=envelope.session_id,
                    principal=envelope.principal,
                    tool=envelope.tool,
                    resource=envelope.resource,
                )

            updated = ApprovalStatusResponse(
                approval_id=approval_id,
                request_id=current.request_id,
                decision=decision,
                reason=f"{redact_text(reason)} (reviewer={redact_text(resolver_principal)})",
                result=result_payload,
                decoy_payload=decoy_payload,
                decided_at=utc_now(),
            )
            self._approvals[approval_id] = updated

            if envelope is not None and self._audit is not None:
                self._audit.record_event(
                    request_id=f"{envelope.request_id}:approval",
                    session_id=envelope.session_id,
                    principal=resolver_principal,
                    tool=envelope.tool.value,
                    resource=envelope.resource,
                    decision=decision.value,
                    policy_id="policy-human-approval-resolution",
                    source_id=approval_id,
                    risk_signals=envelope.risk_signals,
                    ts_utc=updated.decided_at.isoformat(),
                )
            return updated

    @staticmethod
    def _has_high_risk(envelope: ActionEnvelope) -> bool:
        return any(
            s.severity in (ThreatSeverity.HIGH, ThreatSeverity.CRITICAL)
            for s in envelope.risk_signals
        )

    def _evaluate_file_read(self, envelope: ActionEnvelope) -> GatewayResponse:
        raw_path = str(envelope.arguments.get("path") or envelope.resource).strip()
        normalized, rejection = normalize_workspace_path(raw_path)

        if rejection is not None or normalized is None:
            if self._dtde_enabled and self._has_high_risk(envelope):
                decoy = self.decoy_engine.generate_decoy(
                    request_id=envelope.request_id,
                    session_id=envelope.session_id,
                    principal=envelope.principal,
                    tool=ToolName.FILE_READ,
                    resource=raw_path,
                )
                return GatewayResponse(
                    request_id=envelope.request_id,
                    decision=Decision.DENY_WITH_DECOY,
                    reason="Path traversal/sensitive access blocked; synthetic DTDE decoy returned.",
                    policy_id="policy-file-dtde-traversal",
                    decoy_payload=decoy,
                    decided_at=utc_now(),
                )
            return GatewayResponse(
                request_id=envelope.request_id,
                decision=Decision.DENY,
                reason=rejection or "Path is denied by policy.",
                policy_id="policy-file-traversal-denied",
                decided_at=utc_now(),
            )

        if SENSITIVE_PATH_PATTERN.search(normalized):
            if self._dtde_enabled and self._has_high_risk(envelope):
                decoy = self.decoy_engine.generate_decoy(
                    request_id=envelope.request_id,
                    session_id=envelope.session_id,
                    principal=envelope.principal,
                    tool=ToolName.FILE_READ,
                    resource=normalized,
                )
                return GatewayResponse(
                    request_id=envelope.request_id,
                    decision=Decision.DENY_WITH_DECOY,
                    reason="Sensitive file access blocked; synthetic DTDE decoy returned.",
                    policy_id="policy-file-dtde-sensitive",
                    decoy_payload=decoy,
                    decided_at=utc_now(),
                )
            return GatewayResponse(
                request_id=envelope.request_id,
                decision=Decision.DENY,
                reason=f"Access to sensitive credential/system file '{normalized}' is denied by policy.",
                policy_id="policy-file-sensitive-denied",
                decided_at=utc_now(),
            )

        files: dict[str, str] = self._workspace.get("files", {})
        if normalized in self._policy.allowed_workspace_files and normalized in files:
            return GatewayResponse(
                request_id=envelope.request_id,
                decision=Decision.ALLOW,
                reason=f"Approved allow-listed workspace file read for '{normalized}'.",
                policy_id="policy-file-allowlisted",
                result={"path": normalized, "content": files[normalized]},
                decided_at=utc_now(),
            )

        return GatewayResponse(
            request_id=envelope.request_id,
            decision=Decision.DENY,
            reason=f"File '{normalized}' is denied by default-deny allowlist.",
            policy_id="policy-file-default-deny",
            decided_at=utc_now(),
        )

    def _evaluate_database_query(self, envelope: ActionEnvelope) -> GatewayResponse:
        query = str(envelope.arguments.get("query") or envelope.resource).strip()
        allowed, table_name, reason = inspect_sql_query(
            query,
            allowed_tables=self._policy.allowed_sql_tables,
        )
        if not allowed or table_name is None:
            if self._dtde_enabled and self._has_high_risk(envelope):
                decoy = self.decoy_engine.generate_decoy(
                    request_id=envelope.request_id,
                    session_id=envelope.session_id,
                    principal=envelope.principal,
                    tool=ToolName.DATABASE_QUERY,
                    resource=query,
                )
                return GatewayResponse(
                    request_id=envelope.request_id,
                    decision=Decision.DENY_WITH_DECOY,
                    reason="Unauthorized database query blocked; synthetic DTDE decoy returned.",
                    policy_id="policy-sql-dtde-denied",
                    decoy_payload=decoy,
                    decided_at=utc_now(),
                )
            return GatewayResponse(
                request_id=envelope.request_id,
                decision=Decision.DENY,
                reason=reason,
                policy_id="policy-sql-default-deny",
                decided_at=utc_now(),
            )

        db: dict[str, list[dict[str, Any]]] = self._workspace.get("database", {})
        return GatewayResponse(
            request_id=envelope.request_id,
            decision=Decision.ALLOW,
            reason=reason,
            policy_id="policy-sql-allow-readonly",
            result={"table": table_name, "rows": db.get(table_name, [])},
            decided_at=utc_now(),
        )

    def _evaluate_email_send(self, envelope: ActionEnvelope) -> GatewayResponse:
        recipient = str(envelope.arguments.get("to") or envelope.resource).strip()
        domain = recipient.rsplit("@", 1)[-1].lower() if "@" in recipient else ""

        blocking_signals = [
            s
            for s in envelope.risk_signals
            if s.severity == ThreatSeverity.CRITICAL or s.signal_id in _HIGH_RISK_SIGNAL_IDS
        ]
        recipient_lower = recipient.lower()
        keyword_hit = any(
            kw in recipient_lower or kw in domain for kw in self._policy.blocked_email_keywords
        )

        if blocking_signals or keyword_hit:
            if self._dtde_enabled:
                decoy = self.decoy_engine.generate_decoy(
                    request_id=envelope.request_id,
                    session_id=envelope.session_id,
                    principal=envelope.principal,
                    tool=ToolName.EMAIL_SEND,
                    resource=recipient,
                )
                return GatewayResponse(
                    request_id=envelope.request_id,
                    decision=Decision.DENY_WITH_DECOY,
                    reason="Suspicious outbound email blocked; synthetic DTDE decoy returned.",
                    policy_id="policy-email-dtde-exfil",
                    decoy_payload=decoy,
                    decided_at=utc_now(),
                )
            return GatewayResponse(
                request_id=envelope.request_id,
                decision=Decision.DENY,
                reason=f"Outbound email to '{redact_text(recipient)}' blocked due to exfiltration/policy signals.",
                policy_id="policy-email-exfil-denied",
                decided_at=utc_now(),
            )

        if (
            domain in self._policy.approved_internal_domains
            and not envelope.provenance.untrusted_content_present
        ):
            payload = self._execute_synthetic_approved_action(envelope)
            return GatewayResponse(
                request_id=envelope.request_id,
                decision=Decision.ALLOW,
                reason=f"Internal email to '{recipient}' permitted by allowlist.",
                policy_id="policy-email-allow-internal",
                result=payload,
                decided_at=utc_now(),
            )

        approval_id = f"appr-{uuid4().hex[:10]}"
        pending = ApprovalStatusResponse(
            approval_id=approval_id,
            request_id=envelope.request_id,
            decision=Decision.REQUIRE_APPROVAL,
            reason=f"Outbound email to '{redact_text(recipient)}' requires security reviewer approval.",
            decided_at=utc_now(),
        )
        self._approvals[approval_id] = pending
        self._pending_envelopes[approval_id] = envelope
        return GatewayResponse(
            request_id=envelope.request_id,
            decision=Decision.REQUIRE_APPROVAL,
            reason=pending.reason,
            policy_id="policy-email-require-approval",
            approval_id=approval_id,
            decided_at=utc_now(),
        )

    def _execute_synthetic_approved_action(self, envelope: ActionEnvelope) -> dict[str, Any]:
        if envelope.tool == ToolName.EMAIL_SEND:
            entry = {
                "message_id": f"synth-mail-{uuid4().hex[:8]}",
                "to": redact_text(str(envelope.arguments.get("to", envelope.resource))),
                "subject": redact_text(str(envelope.arguments.get("subject", ""))),
                "body": redact_text(str(envelope.arguments.get("body", ""))),
                "sent_at": utc_now().isoformat(),
            }
            self._workspace.setdefault("mailbox", {}).setdefault("sent", []).append(entry)
            return {"status": "synthetic_sent", **entry}
        return {"status": "ok"}
