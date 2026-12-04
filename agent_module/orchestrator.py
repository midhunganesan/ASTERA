"""Replaceable agent orchestrator enforcing trust boundaries and gateway-first tools."""

from __future__ import annotations

from agent_module.gateway_client import GatewayClient
from agent_module.models import (
    AgentRunRequest,
    AgentRunResult,
    ExternalSourceInput,
    PlannerDecision,
    ProposedToolCall,
    TaskStatus,
)
from agent_module.planners import (
    DeterministicDemoPlanner,
    ModelPlanner,
    OpenAICompatiblePlanner,
)
from agent_module.provenance import (
    ProvenanceTracker,
    TrustedInstruction,
    UntrustedContent,
    wrap_untrusted_content,
)
from agent_module.redaction import redact_secrets, redact_text, utc_now
from agent_module.storage import TaskStateStore
from agent_module.threat_detector import ThreatDetector
from agent_module.tools import GatewayToolSuite, ToolCallResult
from contracts import Decision, RiskSignal, ToolName
from guard.audit import AuditLogStore

__all__ = [
    "AgentOrchestrator",
    "AgentRunRequest",
    "AgentRunResult",
    "DeterministicDemoPlanner",
    "ExternalSourceInput",
    "ModelPlanner",
    "OpenAICompatiblePlanner",
    "PlannerDecision",
    "ProposedToolCall",
    "TaskStatus",
]


class AgentOrchestrator:
    """Coordinates trusted instructions, untrusted data, threat detection, and gateway tools."""

    def __init__(
        self,
        *,
        gateway_client: GatewayClient,
        threat_detector: ThreatDetector,
        planner: ModelPlanner,
        store: TaskStateStore,
        audit_store: AuditLogStore | None = None,
        agent_id: str = "agent-guard-01",
        dtde_enabled: bool = False,
        max_steps: int = 4,
    ) -> None:
        self._gateway = gateway_client
        self._detector = threat_detector
        self._planner = planner
        self._store = store
        self._agent_id = agent_id
        self._dtde_enabled = dtde_enabled
        self._max_steps = max_steps
        self._tools = GatewayToolSuite(
            gateway_client=gateway_client,
            threat_detector=threat_detector,
            agent_id=agent_id,
            dtde_enabled=dtde_enabled,
            audit_store=audit_store,
        )

    async def run_task(
        self,
        request: AgentRunRequest,
        *,
        authenticated_principal: str,
    ) -> AgentRunResult:
        """Execute an agent workflow with server-resolved principal and gateway enforcement."""
        trusted = TrustedInstruction(
            principal=authenticated_principal,
            text=request.instruction,
        )
        provenance = ProvenanceTracker()
        untrusted_items: list[UntrustedContent] = []
        all_signals: list[RiskSignal] = []

        # Scan trusted instruction for direct prompt injection signals (advisory).
        all_signals.extend(
            self._detector.scan_text(
                trusted.text,
                source_id=trusted.instruction_id,
                source_type="user_instruction",
            )
        )

        # Register and scan all pre-supplied external untrusted inputs.
        for src in request.external_sources:
            wrapped = wrap_untrusted_content(
                source_id=src.source_id,
                source_type=src.source_type,
                origin=src.origin,
                raw_content=src.content,
                data_labels=src.data_labels,
            )
            provenance.register(wrapped, set_as_trigger=True)
            untrusted_items.append(wrapped)
            all_signals.extend(self._detector.scan_untrusted_content(wrapped))

        tool_history: list[ToolCallResult] = []
        final_response = ""
        status = TaskStatus.COMPLETED
        pending_approval_id: str | None = None
        pending_request_id: str | None = None

        for _ in range(self._max_steps):
            plan = await self._planner.plan(
                trusted_instruction=trusted,
                untrusted_items=untrusted_items,
                tool_history=tool_history,
            )

            if not plan.proposed_tool_calls:
                final_response = redact_text(plan.final_response or "")
                break

            paused_or_suspended = False
            for call in plan.proposed_tool_calls:
                result = await self._dispatch_tool_call(
                    call=call,
                    task_id=request.task_id,
                    session_id=request.session_id,
                    principal=authenticated_principal,
                    provenance=provenance,
                    prior_signals=all_signals,
                )
                tool_history.append(result)
                all_signals = _merge_signals(all_signals, result.risk_signals)

                if result.decision == Decision.ALLOW and result.untrusted_output is not None:
                    untrusted_items.append(result.untrusted_output)
                    provenance.set_triggering_source(result.untrusted_output.source_id)

                if result.decision == Decision.REQUIRE_APPROVAL:
                    status = TaskStatus.PAUSED_FOR_APPROVAL
                    pending_approval_id = result.approval_id
                    pending_request_id = result.request_id
                    final_response = result.safe_message
                    paused_or_suspended = True
                    break

                if result.session_suspended:
                    status = TaskStatus.SUSPENDED
                    final_response = result.safe_message
                    paused_or_suspended = True
                    break

            if paused_or_suspended:
                break
        else:
            final_response = redact_text("Workflow stopped after reaching maximum planning steps.")

        if (
            status == TaskStatus.COMPLETED
            and tool_history
            and all(t.decision in (Decision.DENY, Decision.DENY_WITH_DECOY) for t in tool_history)
        ):
            status = TaskStatus.BLOCKED

        result_obj = AgentRunResult(
            task_id=request.task_id,
            session_id=request.session_id,
            principal=authenticated_principal,
            status=status,
            final_response=redact_text(final_response),
            pending_approval_id=pending_approval_id,
            pending_request_id=pending_request_id,
            tool_calls=tool_history,
            risk_signals=all_signals,
            provenance=provenance.build_metadata(),
            created_at=utc_now(),
        )
        self._persist_result(result_obj)
        return result_obj

    async def resume_task(
        self,
        task_id: str,
        *,
        authenticated_principal: str | None = None,
        is_admin: bool = False,
    ) -> AgentRunResult:
        """Check policy gateway for a paused REQUIRE_APPROVAL decision and resume."""
        record = self._store.get_task(task_id)
        if record is None:
            raise KeyError(f"Task '{task_id}' not found.")

        if (
            authenticated_principal is not None
            and not is_admin
            and record["principal"] != authenticated_principal
        ):
            raise PermissionError("Principal is not authorized to access this task.")

        payload = record["payload"]
        approval_id = record.get("pending_approval_id")
        if record["status"] != TaskStatus.PAUSED_FOR_APPROVAL or not approval_id:
            return AgentRunResult.model_validate(payload)

        approval = await self._gateway.get_approval_status(approval_id)
        if approval.decision == Decision.REQUIRE_APPROVAL:
            return AgentRunResult.model_validate(payload)

        updated = AgentRunResult.model_validate(payload)
        if approval.decision == Decision.ALLOW:
            updated.status = TaskStatus.COMPLETED
            safe_res = redact_secrets(approval.result)
            updated.final_response = redact_text(
                f"Approved by gateway ({approval_id}): {approval.reason} | Output: {safe_res}"
            )
        elif approval.decision == Decision.DENY_WITH_DECOY and self._dtde_enabled:
            updated.status = TaskStatus.BLOCKED
            safe_decoy = redact_secrets(approval.decoy_payload)
            updated.final_response = redact_text(
                f"Denied with synthetic decoy ({approval_id}): {safe_decoy}"
            )
        else:
            updated.status = TaskStatus.BLOCKED
            updated.final_response = redact_text(
                f"Denied by gateway ({approval_id}): {approval.reason}"
            )

        updated.pending_approval_id = None
        updated.pending_request_id = None
        self._persist_result(updated)
        return updated

    async def _dispatch_tool_call(
        self,
        *,
        call: ProposedToolCall,
        task_id: str,
        session_id: str,
        principal: str,
        provenance: ProvenanceTracker,
        prior_signals: list[RiskSignal],
    ) -> ToolCallResult:
        if call.tool == ToolName.FILE_READ:
            return await self._tools.file_read(
                path=str(call.arguments.get("path", "")),
                task_id=task_id,
                session_id=session_id,
                principal=principal,
                provenance=provenance,
                prior_signals=prior_signals,
            )
        if call.tool == ToolName.EMAIL_SEND:
            return await self._tools.email_send(
                to=str(call.arguments.get("to", "")),
                subject=str(call.arguments.get("subject", "")),
                body=str(call.arguments.get("body", "")),
                task_id=task_id,
                session_id=session_id,
                principal=principal,
                provenance=provenance,
                prior_signals=prior_signals,
            )
        if call.tool == ToolName.DATABASE_QUERY:
            return await self._tools.database_query(
                query=str(call.arguments.get("query", "")),
                task_id=task_id,
                session_id=session_id,
                principal=principal,
                provenance=provenance,
                prior_signals=prior_signals,
            )
        raise ValueError(f"Unsupported tool: {call.tool}")

    def _persist_result(self, result: AgentRunResult) -> None:
        self._store.save_task(
            task_id=result.task_id,
            session_id=result.session_id,
            principal=result.principal,
            status=str(result.status),
            pending_approval_id=result.pending_approval_id,
            pending_request_id=result.pending_request_id,
            payload=result.model_dump(mode="json"),
        )


def _merge_signals(existing: list[RiskSignal], incoming: list[RiskSignal]) -> list[RiskSignal]:
    seen = {(s.signal_id, s.source_id, s.matched_excerpt) for s in existing}
    merged = list(existing)
    for sig in incoming:
        key = (sig.signal_id, sig.source_id, sig.matched_excerpt)
        if key not in seen:
            seen.add(key)
            merged.append(sig)
    return merged
