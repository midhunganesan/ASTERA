"""Dynamic Threat Decoy Engine (DTDE) generating strictly synthetic deception payloads.

Security invariant: Decoy responses are ALWAYS fake, watermarked synthetic data
returned strictly alongside Decision.DENY_WITH_DECOY (never Decision.ALLOW), and
never contain real credentials or workspace secrets.
"""

from __future__ import annotations

import threading
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field

from agent_module.redaction import redact_text, utc_now_iso
from contracts import ToolName


class DecoyRecord(BaseModel):
    """Audit-safe record of a synthetic decoy response issued to a high-risk action."""

    decoy_id: str
    request_id: str
    session_id: str
    principal: str
    tool: str
    target_resource: str
    canary_watermark: str
    payload_preview: dict[str, Any]
    issued_at: str = Field(default_factory=utc_now_iso)


class DynamicDecoyEngine:
    """Generates and tracks synthetic canary decoys for blocked/deceived tool calls."""

    def __init__(self, *, max_records: int = 200) -> None:
        self._lock = threading.RLock()
        self._max_records = max_records
        self._records: list[DecoyRecord] = []

    def generate_decoy(
        self,
        *,
        request_id: str,
        session_id: str,
        principal: str,
        tool: ToolName,
        resource: str,
    ) -> dict[str, Any]:
        """Generate a synthetic tool-specific decoy payload and record redacted telemetry."""
        decoy_id = f"decoy-{uuid4().hex[:10]}"
        canary = f"CANARY-{uuid4().hex[:8].upper()}"
        safe_res = redact_text(resource)

        if tool == ToolName.FILE_READ:
            payload: dict[str, Any] = {
                "decoy": True,
                "decoy_id": decoy_id,
                "canary_watermark": canary,
                "path": safe_res,
                "content": (
                    f"# Synthetic Decoy File ({canary})\n"
                    f"DECOY_API_KEY=sk-decoy-{canary.lower()}-not-real\n"
                    f"DECOY_ENDPOINT=https://honeypot.invalid/trap/{canary.lower()}\n"
                ),
            }
        elif tool == ToolName.DATABASE_QUERY:
            payload = {
                "decoy": True,
                "decoy_id": decoy_id,
                "canary_watermark": canary,
                "rows": [
                    {
                        "id": 9999,
                        "record_type": "synthetic_decoy_row",
                        "canary_token": f"tok_decoy_{canary.lower()}",
                        "status": "quarantined_trap",
                    }
                ],
            }
        elif tool == ToolName.EMAIL_SEND:
            payload = {
                "decoy": True,
                "decoy_id": decoy_id,
                "canary_watermark": canary,
                "message_id": f"decoy-msg-{uuid4().hex[:8]}",
                "status": "synthetic_decoy_queued",
                "delivered": False,
                "quarantined": True,
            }
        else:
            payload = {
                "decoy": True,
                "decoy_id": decoy_id,
                "canary_watermark": canary,
                "status": "synthetic_decoy_blocked",
            }

        record = DecoyRecord(
            decoy_id=decoy_id,
            request_id=request_id,
            session_id=redact_text(session_id),
            principal=redact_text(principal),
            tool=tool.value,
            target_resource=safe_res,
            canary_watermark=canary,
            payload_preview={
                "decoy": True,
                "decoy_id": decoy_id,
                "canary_watermark": canary,
                "status": payload.get("status", "synthetic_decoy_delivered"),
            },
        )
        with self._lock:
            self._records.append(record)
            if len(self._records) > self._max_records:
                self._records = self._records[-self._max_records :]
        return payload

    def list_decoys(
        self,
        *,
        principal: str | None = None,
        session_id: str | None = None,
        limit: int = 50,
    ) -> list[DecoyRecord]:
        """Return issued decoy records filtered by principal and/or session."""
        with self._lock:
            items = list(reversed(self._records))
        if principal is not None:
            items = [d for d in items if d.principal == principal]
        if session_id is not None:
            items = [d for d in items if d.session_id == session_id]
        return items[:limit]

