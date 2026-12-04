"""Gateway client interface, in-process PolicyEngine adapter, and HTTP gateway client."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

import httpx

from agent_module.redaction import redact_text
from contracts import (
    ActionEnvelope,
    ApprovalStatusResponse,
    Decision,
    GatewayResponse,
)
from guard.audit import AuditLogStore
from guard.events import SecurityEventBus
from guard.policy_engine import DEFAULT_WORKSPACE_PATH, PolicyEngine


class GatewayClientError(RuntimeError):
    """Raised when the gateway transport fails or returns an invalid payload."""


class GatewayClient(ABC):
    """Abstract interface between the agent orchestrator and the policy gateway."""

    @abstractmethod
    async def evaluate_action(self, envelope: ActionEnvelope) -> GatewayResponse:
        """Send canonical ActionEnvelope to the policy gateway for authorization."""

    @abstractmethod
    async def get_approval_status(self, approval_id: str) -> ApprovalStatusResponse:
        """Poll the policy gateway for the outcome of a REQUIRE_APPROVAL hold."""


class HttpGatewayClient(GatewayClient):
    """HTTP client for a remote FastAPI policy gateway reusing a single AsyncClient."""

    def __init__(
        self,
        *,
        base_url: str,
        timeout_seconds: float = 10.0,
        transport: httpx.AsyncBaseTransport | None = None,
        api_key: str = "",
    ) -> None:
        self._base_url = base_url.rstrip("/")
        headers: dict[str, str] = {}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        self._client = httpx.AsyncClient(
            timeout=timeout_seconds,
            transport=transport,
            headers=headers,
        )

    async def evaluate_action(self, envelope: ActionEnvelope) -> GatewayResponse:
        """POST canonical ActionEnvelope to /v1/gateway/evaluate."""
        url = f"{self._base_url}/v1/gateway/evaluate"
        try:
            response = await self._client.post(url, json=envelope.model_dump(mode="json"))
            response.raise_for_status()
            return GatewayResponse.model_validate(response.json())
        except (httpx.HTTPError, ValueError) as exc:
            raise GatewayClientError(f"Gateway evaluation request failed: {redact_text(str(exc))}") from exc

    async def get_approval_status(self, approval_id: str) -> ApprovalStatusResponse:
        """GET approval resolution from /v1/gateway/approvals/{approval_id}."""
        url = f"{self._base_url}/v1/gateway/approvals/{approval_id}"
        try:
            response = await self._client.get(url)
            response.raise_for_status()
            return ApprovalStatusResponse.model_validate(response.json())
        except (httpx.HTTPError, ValueError) as exc:
            raise GatewayClientError(f"Gateway approval lookup failed: {redact_text(str(exc))}") from exc

    async def aclose(self) -> None:
        """Close the underlying connection pool cleanly."""
        await self._client.aclose()


class InProcessGatewayClient(GatewayClient):
    """In-process PolicyEngine implementation of GatewayClient with full auditing."""

    def __init__(
        self,
        *,
        fixtures_path: str | Path = DEFAULT_WORKSPACE_PATH,
        dtde_enabled: bool = False,
        audit_store: AuditLogStore | None = None,
        event_bus: SecurityEventBus | None = None,
        engine: PolicyEngine | None = None,
    ) -> None:
        self.engine = engine or PolicyEngine(
            fixtures_path=fixtures_path,
            audit_store=audit_store,
            event_bus=event_bus,
            dtde_enabled=dtde_enabled,
            strike_threshold=1 if dtde_enabled else 1000,
        )

    @property
    def evaluated_envelopes(self) -> list[ActionEnvelope]:
        """Return evaluated envelopes recorded by the underlying PolicyEngine."""
        return self.engine.evaluated_envelopes

    async def evaluate_action(self, envelope: ActionEnvelope) -> GatewayResponse:
        """Evaluate ActionEnvelope synchronously via PolicyEngine and map to GatewayResponse."""
        res = self.engine.evaluate_envelope(envelope)
        return GatewayResponse(
            request_id=res.request_id,
            decision=res.decision,
            reason=res.reason,
            policy_id=res.policy_id,
            approval_id=res.approval_id,
            result=res.result,
            decoy_payload=res.decoy_payload,
            session_suspended=res.session_suspended,
        )

    async def get_approval_status(self, approval_id: str) -> ApprovalStatusResponse:
        """Look up approval state, raising GatewayClientError for unknown IDs."""
        try:
            return self.engine.get_approval_status(approval_id)
        except KeyError as exc:
            raise GatewayClientError(str(exc)) from exc

    def resolve_approval(
        self,
        approval_id: str,
        *,
        decision: Decision,
        reason: str = "Resolved by authorized security reviewer.",
        resolver_principal: str = "secadmin",
    ) -> ApprovalStatusResponse:
        """Resolve a held REQUIRE_APPROVAL action through the PolicyEngine."""
        try:
            return self.engine.resolve_approval(
                approval_id,
                decision=decision,
                reason=reason,
                resolver_principal=resolver_principal,
            )
        except KeyError as exc:
            raise GatewayClientError(str(exc)) from exc

    def list_approvals(self, *, principal: str | None = None) -> list[dict[str, Any]]:
        """List approval holds visible to the requesting principal."""
        return self.engine.list_approvals(principal=principal)

    def resolve_stub_approval(
        self,
        approval_id: str,
        *,
        decision: Decision,
        reason: str = "Resolved by reviewer.",
    ) -> ApprovalStatusResponse:
        """Backward-compatible wrapper delegating to resolve_approval."""
        return self.resolve_approval(approval_id, decision=decision, reason=reason)


# Backward-compatible symbol export for existing test suites
LocalGatewayStub = InProcessGatewayClient
