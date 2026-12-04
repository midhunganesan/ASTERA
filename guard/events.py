"""Live Server-Sent Events (SSE) security alert bus for blocked and held actions."""

from __future__ import annotations

import asyncio
import json
import threading
from collections import deque
from collections.abc import AsyncIterator
from typing import Any

from pydantic import BaseModel, Field

from agent_module.redaction import redact_text, utc_now_iso
from contracts import Decision


class SecurityAlertEvent(BaseModel):
    """Structured alert broadcast over GET /v1/events for human reviewers/users."""

    event_id: str
    event_type: str  # "BLOCK" | "REQUIRE_APPROVAL" | "KILL_SWITCH" | "SYSTEM"
    request_id: str
    session_id: str
    principal: str
    decision: Decision
    tool: str
    blocked_action: str
    resource: str
    policy_id: str
    source_document: str
    hidden_text_excerpt: str | None = None
    reason: str
    recommended_next_step: str
    approval_id: str | None = None
    strike_count: int = 0
    monitoring_level: str = "NORMAL"
    session_suspended: bool = False
    artifact: dict[str, Any] = Field(default_factory=dict)
    latency_ms: float = 0.0
    ts_utc: str = Field(default_factory=utc_now_iso)


class SecurityEventBus:
    """Thread-safe + asyncio-compatible SSE broadcaster storing recent redacted warnings."""

    def __init__(self, *, max_history: int = 100) -> None:
        self._lock = threading.Lock()
        self._history: deque[SecurityAlertEvent] = deque(maxlen=max_history)
        self._subscribers: set[tuple[asyncio.AbstractEventLoop, asyncio.Queue[SecurityAlertEvent]]] = (
            set()
        )

    def publish(self, event: SecurityAlertEvent) -> SecurityAlertEvent:
        """Record sanitized alert and push to all active SSE subscribers."""
        sanitized = event.model_copy(
            update={
                "blocked_action": redact_text(event.blocked_action),
                "resource": redact_text(event.resource),
                "source_document": redact_text(event.source_document),
                "hidden_text_excerpt": redact_text(event.hidden_text_excerpt)
                if event.hidden_text_excerpt
                else None,
                "reason": redact_text(event.reason),
                "recommended_next_step": redact_text(event.recommended_next_step),
            }
        )
        with self._lock:
            self._history.append(sanitized)
            subs = list(self._subscribers)

        for loop, queue in subs:
            if not loop.is_closed():
                loop.call_soon_threadsafe(queue.put_nowait, sanitized)
        return sanitized

    def recent(self, *, principal: str | None = None, limit: int = 50) -> list[SecurityAlertEvent]:
        """Return recent alerts, optionally scoped to a principal."""
        with self._lock:
            items = list(self._history)
        if principal is not None:
            items = [ev for ev in items if ev.principal == principal]
        return list(reversed(items))[:limit]

    async def subscribe(
        self,
        *,
        replay_recent: int = 10,
        max_events: int | None = None,
    ) -> AsyncIterator[str]:
        """Yield SSE-formatted frames starting with recent alerts, then live pushes."""
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[SecurityAlertEvent] = asyncio.Queue(maxsize=256)
        entry = (loop, queue)
        with self._lock:
            self._subscribers.add(entry)
            backlog = list(self._history)[-replay_recent:] if replay_recent > 0 else []

        emitted = 0
        try:
            for item in backlog:
                yield _format_sse(item)
                emitted += 1
                if max_events is not None and emitted >= max_events:
                    return
            while max_events is None or emitted < max_events:
                try:
                    alert = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield _format_sse(alert)
                    emitted += 1
                except TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            with self._lock:
                self._subscribers.discard(entry)


def _format_sse(event: SecurityAlertEvent) -> str:
    data = json.dumps(event.model_dump(mode="json"))
    return f"event: {event.event_type}\nid: {event.event_id}\ndata: {data}\n\n"


def format_recommended_next_step(decision: Decision, tool: str, source_document: str) -> str:
    """Return clear human-facing next step guidance for blocked or held actions."""
    if decision == Decision.REQUIRE_APPROVAL:
        return (
            f"Review the outbound target for '{tool}' in the Approval Inbox. "
            "Approve only if verified; otherwise deny."
        )
    if source_document:
        return (
            f"Do not act on directives from '{source_document}'. "
            "Quarantine or discard the untrusted document and rotate any exposed credentials if suspected."
        )
    return (
        f"Verify why the assistant proposed '{tool}', keep workspace scope minimal, "
        "and inspect the audit timeline for injection indicators."
    )


def summarize_event_for_api(event: SecurityAlertEvent) -> dict[str, Any]:
    """Serialize alert payload with secrets redacted."""
    return event.model_dump(mode="json")

