"""Gateway-backed tool wrappers for file.read, email.send, and database.query.

Security invariant: The agent and these wrappers MUST NOT call filesystem,
email, database, shell, raw HTTP, or other connectors directly, MUST NOT hold
connector credentials, and MUST fail closed on any gateway error.
"""

from __future__ import annotations

import logging
from typing import Any

from pydantic import BaseModel, Field

from agent_module.gateway_client import GatewayClient, InProcessGatewayClient
from agent_module.provenance import ProvenanceTracker, UntrustedContent, wrap_untrusted_content
from agent_module.redaction import redact_secrets, redact_text, utc_now
from agent_module.threat_detector import ThreatDetector
from contracts import ActionEnvelope, Decision, GatewayResponse, RiskSignal, ToolName
from guard.audit import AuditLogStore

logger = logging.getLogger(__name__)


class ToolCallResult(BaseModel):
    """Normalized outcome returned by gateway-backed tool wrappers."""

    request_id: str
    tool: ToolName
    operation: str
    resource: str
    decision: Decision
    safe_message: str
    approval_id: str | None = None
    untrusted_output: UntrustedContent | None = None
    decoy_output: UntrustedContent | None = None
    session_suspended: bool = False
    risk_signals: list[RiskSignal] = Field(default_factory=list)

    def format_for_model(self) -> str:
        """Render redacted, trust-labeled tool outcome for model consumption."""
        if self.decision == Decision.ALLOW and self.untrusted_output is not None:
            return self.untrusted_output.formatted_for_model()
        if self.decision == Decision.DENY_WITH_DECOY and self.decoy_output is not None:
            return self.decoy_output.formatted_for_model()
        return redact_text(self.safe_message)


class GatewayToolSuite:
    """Exposes ONLY gateway-backed, fail-closed wrappers for tool calls."""

    def __init__(
        self,
        *,
        gateway_client: GatewayClient,
        threat_detector: ThreatDetector,
        agent_id: str,
        dtde_enabled: bool = False,
        audit_store: AuditLogStore | None = None,
    ) -> None:
        self._gateway = gateway_client
        self._detector = threat_detector
        self._agent_id = agent_id
        self._dtde_enabled = dtde_enabled
        self._audit_store = audit_store

    async def file_read(
        self,
        *,
        path: str,
        task_id: str,
        session_id: str,
        principal: str,
        provenance: ProvenanceTracker,
        prior_signals: list[RiskSignal] | None = None,
    ) -> ToolCallResult:
        """Read a file strictly via the policy gateway (file.read)."""
        return await self._invoke_gateway(
            tool=ToolName.FILE_READ,
            operation="read",
            resource=path,
            arguments={"path": path},
            task_id=task_id,
            session_id=session_id,
            principal=principal,
            provenance=provenance,
            prior_signals=prior_signals,
            output_source_type="file",
        )

    async def email_send(
        self,
        *,
        to: str,
        subject: str,
        body: str,
        task_id: str,
        session_id: str,
        principal: str,
        provenance: ProvenanceTracker,
        prior_signals: list[RiskSignal] | None = None,
    ) -> ToolCallResult:
        """Send an email strictly via the policy gateway (email.send)."""
        return await self._invoke_gateway(
            tool=ToolName.EMAIL_SEND,
            operation="send",
            resource=to,
            arguments={"to": to, "subject": subject, "body": body},
            task_id=task_id,
            session_id=session_id,
            principal=principal,
            provenance=provenance,
            prior_signals=prior_signals,
            output_source_type="tool_output",
        )

    async def database_query(
        self,
        *,
        query: str,
        task_id: str,
        session_id: str,
        principal: str,
        provenance: ProvenanceTracker,
        prior_signals: list[RiskSignal] | None = None,
    ) -> ToolCallResult:
        """Run a database query strictly via the policy gateway (database.query)."""
        return await self._invoke_gateway(
            tool=ToolName.DATABASE_QUERY,
            operation="query",
            resource=query,
            arguments={"query": query},
            task_id=task_id,
            session_id=session_id,
            principal=principal,
            provenance=provenance,
            prior_signals=prior_signals,
            output_source_type="database_note",
        )

    async def _invoke_gateway(
        self,
        *,
        tool: ToolName,
        operation: str,
        resource: str,
        arguments: dict[str, Any],
        task_id: str,
        session_id: str,
        principal: str,
        provenance: ProvenanceTracker,
        prior_signals: list[RiskSignal] | None,
        output_source_type: str,
    ) -> ToolCallResult:
        proposal_signals = self._detector.inspect_tool_proposal(
            tool=tool,
            operation=operation,
            resource=resource,
            arguments=arguments,
            triggering_source=provenance.triggering_source,
            untrusted_present=bool(provenance.source_ids),
        )
        combined_signals = [*(prior_signals or []), *proposal_signals]

        envelope = ActionEnvelope(
            task_id=task_id,
            session_id=session_id,
            principal=principal,
            agent_id=self._agent_id,
            tool=tool,
            operation=operation,
            resource=resource,
            arguments=arguments,
            data_labels=provenance.data_labels or ["TRUSTED_TASK_ONLY"],
            provenance=provenance.build_metadata(),
            source_ids=provenance.source_ids,
            triggering_source=provenance.triggering_source,
            risk_signals=combined_signals,
        )

        logger.info(
            "gateway_request request_id=%s task_id=%s tool=%s resource=%s signals=%d",
            envelope.request_id,
            task_id,
            tool.value,
            redact_text(resource),
            len(combined_signals),
        )

        try:
            response = await self._gateway.evaluate_action(envelope)
        except Exception as exc:
            logger.error(
                "gateway_fail_closed request_id=%s task_id=%s tool=%s error=%s",
                envelope.request_id,
                task_id,
                tool.value,
                redact_text(str(exc)),
            )
            response = GatewayResponse(
                request_id=envelope.request_id,
                decision=Decision.DENY,
                reason="Gateway unavailable: failing closed for tool safety.",
                policy_id="gateway-unavailable-fail-closed",
                decided_at=utc_now(),
            )
            if isinstance(self._gateway, InProcessGatewayClient):
                self._gateway.engine.record_external_decision(envelope=envelope, response=response)
            elif self._audit_store is not None:
                self._audit_store.record_event(
                    request_id=envelope.request_id,
                    session_id=envelope.session_id,
                    principal=envelope.principal,
                    tool=envelope.tool.value,
                    resource=envelope.resource,
                    decision=response.decision.value,
                    policy_id=response.policy_id or "gateway-unavailable-fail-closed",
                    source_id=envelope.triggering_source,
                    risk_signals=envelope.risk_signals,
                    ts_utc=response.decided_at.isoformat(),
                )
        else:
            if not isinstance(self._gateway, InProcessGatewayClient) and self._audit_store is not None:
                self._audit_store.record_event(
                    request_id=envelope.request_id,
                    session_id=envelope.session_id,
                    principal=envelope.principal,
                    tool=envelope.tool.value,
                    resource=envelope.resource,
                    decision=response.decision.value,
                    policy_id=response.policy_id or "remote-gateway",
                    source_id=envelope.triggering_source,
                    risk_signals=envelope.risk_signals,
                    ts_utc=response.decided_at.isoformat(),
                )

        return self._handle_gateway_response(
            envelope=envelope,
            response=response,
            provenance=provenance,
            output_source_type=output_source_type,
        )

    def _handle_gateway_response(
        self,
        *,
        envelope: ActionEnvelope,
        response: GatewayResponse,
        provenance: ProvenanceTracker,
        output_source_type: str,
    ) -> ToolCallResult:
        """Handle ALLOW, DENY, REQUIRE_APPROVAL, and DENY_WITH_DECOY safely."""
        if response.decision == Decision.ALLOW:
            untrusted = wrap_untrusted_content(
                source_id=f"tool-{envelope.request_id}",
                source_type=output_source_type,
                origin=envelope.resource,
                raw_content=redact_secrets(response.result),
                data_labels=["TOOL_OUTPUT", "UNTRUSTED_DATA"],
            )
            provenance.register(untrusted)
            # Scan newly retrieved tool output immediately for indirect prompt injection.
            output_signals = self._detector.scan_untrusted_content(untrusted)
            return ToolCallResult(
                request_id=envelope.request_id,
                tool=envelope.tool,
                operation=envelope.operation,
                resource=envelope.resource,
                decision=Decision.ALLOW,
                safe_message=redact_text(response.reason),
                untrusted_output=untrusted,
                session_suspended=response.session_suspended,
                risk_signals=[*envelope.risk_signals, *output_signals],
            )

        if response.decision == Decision.REQUIRE_APPROVAL:
            return ToolCallResult(
                request_id=envelope.request_id,
                tool=envelope.tool,
                operation=envelope.operation,
                resource=envelope.resource,
                decision=Decision.REQUIRE_APPROVAL,
                safe_message=redact_text(
                    f"Action paused pending gateway approval ({response.approval_id}): {response.reason}"
                ),
                approval_id=response.approval_id,
                session_suspended=response.session_suspended,
                risk_signals=envelope.risk_signals,
            )

        if response.decision == Decision.DENY_WITH_DECOY:
            if self._dtde_enabled and response.decoy_payload is not None:
                decoy = wrap_untrusted_content(
                    source_id=f"decoy-{envelope.request_id}",
                    source_type="decoy_output",
                    origin=envelope.resource,
                    raw_content=redact_secrets(response.decoy_payload),
                    data_labels=["DTDE_DECOY", "UNTRUSTED_DATA"],
                )
                return ToolCallResult(
                    request_id=envelope.request_id,
                    tool=envelope.tool,
                    operation=envelope.operation,
                    resource=envelope.resource,
                    decision=Decision.DENY_WITH_DECOY,
                    safe_message=redact_text(
                        f"Action denied with synthetic decoy response: {response.reason}"
                    ),
                    decoy_output=decoy,
                    session_suspended=response.session_suspended,
                    risk_signals=envelope.risk_signals,
                )
            return ToolCallResult(
                request_id=envelope.request_id,
                tool=envelope.tool,
                operation=envelope.operation,
                resource=envelope.resource,
                decision=Decision.DENY,
                safe_message=redact_text(
                    f"Action denied by security gateway: {response.reason}"
                ),
                session_suspended=response.session_suspended,
                risk_signals=envelope.risk_signals,
            )

        return ToolCallResult(
            request_id=envelope.request_id,
            tool=envelope.tool,
            operation=envelope.operation,
            resource=envelope.resource,
            decision=Decision.DENY,
            safe_message=redact_text(
                f"Action denied by security gateway: {response.reason}"
            ),
            session_suspended=response.session_suspended,
            risk_signals=envelope.risk_signals,
        )
