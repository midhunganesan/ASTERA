"""Append-only, hash-chained SQLite audit trail for every security decision."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel

from agent_module.redaction import redact_secrets, redact_text, utc_now_iso
from contracts import RiskSignal

GENESIS_HASH = "0" * 64


class AuditEventRecord(BaseModel):
    """Single immutable audit event returned by query/verification APIs."""

    id: int
    ts_utc: str
    request_id: str
    session_id: str
    principal: str
    tool: str
    resource: str
    decision: str
    policy_id: str
    source_id: str
    signals: list[dict[str, Any]]
    prev_hash: str
    hash: str


class AuditVerifyResult(BaseModel):
    """Result of recomputing the entire SHA-256 hash chain over audit_events."""

    valid: bool
    checked_count: int
    first_broken_id: int | None = None
    reason: str


def _compute_event_hash(
    *,
    ts_utc: str,
    request_id: str,
    session_id: str,
    principal: str,
    tool: str,
    resource: str,
    decision: str,
    policy_id: str,
    source_id: str,
    signals_json: str,
    prev_hash: str,
) -> str:
    payload = json.dumps(
        {
            "ts_utc": ts_utc,
            "request_id": request_id,
            "session_id": session_id,
            "principal": principal,
            "tool": tool,
            "resource": resource,
            "decision": decision,
            "policy_id": policy_id,
            "source_id": source_id,
            "signals_json": signals_json,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _csv_safe(value: str) -> str:
    """Prevent spreadsheet CSV formula injection when exporting logs."""
    if value and value[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{value}"
    return value


class AuditLogStore:
    """Append-only, SHA-256 hash-chained SQLite audit store with WAL enabled."""

    def __init__(self, database_url: str = "sqlite:///./guard_state.db") -> None:
        self._db_path = self._parse_sqlite_path(database_url)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    @staticmethod
    def _parse_sqlite_path(database_url: str) -> str:
        if database_url == "sqlite:///:memory:":
            return ":memory:"
        if database_url.startswith("sqlite:///"):
            raw = database_url.removeprefix("sqlite:///")
            Path(raw).parent.mkdir(parents=True, exist_ok=True)
            return raw
        raise ValueError("Only sqlite:/// database URLs are supported.")

    def _init_schema(self) -> None:
        with self._lock:
            if self._db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts_utc TEXT NOT NULL,
                    request_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    principal TEXT NOT NULL,
                    tool TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    policy_id TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    signals_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    hash TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_session ON audit_events(session_id)"
            )
            self._conn.commit()

    def record_event(
        self,
        *,
        request_id: str,
        session_id: str,
        principal: str,
        tool: str,
        resource: str,
        decision: str,
        policy_id: str,
        source_id: str | None = None,
        risk_signals: list[RiskSignal] | list[dict[str, Any]] | None = None,
        ts_utc: str | None = None,
    ) -> AuditEventRecord:
        """Redact sensitive fields, chain SHA-256 hash to previous entry, and append."""
        safe_ts = ts_utc or utc_now_iso()
        safe_req = redact_text(request_id)
        safe_sess = redact_text(session_id)
        safe_principal = redact_text(principal)
        safe_tool = redact_text(tool)
        safe_resource = redact_text(resource)
        safe_decision = redact_text(decision)
        safe_policy = redact_text(policy_id or "unspecified-policy")
        safe_source = redact_text(source_id or "")

        serialized_signals: list[dict[str, Any]] = []
        for sig in risk_signals or []:
            if isinstance(sig, RiskSignal):
                serialized_signals.append(redact_secrets(sig.model_dump(mode="json")))
            else:
                serialized_signals.append(redact_secrets(dict(sig)))
        signals_json = json.dumps(serialized_signals, sort_keys=True, separators=(",", ":"))

        with self._lock:
            row = self._conn.execute(
                "SELECT hash FROM audit_events ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = str(row["hash"]) if row is not None else GENESIS_HASH
            event_hash = _compute_event_hash(
                ts_utc=safe_ts,
                request_id=safe_req,
                session_id=safe_sess,
                principal=safe_principal,
                tool=safe_tool,
                resource=safe_resource,
                decision=safe_decision,
                policy_id=safe_policy,
                source_id=safe_source,
                signals_json=signals_json,
                prev_hash=prev_hash,
            )
            cursor = self._conn.execute(
                """
                INSERT INTO audit_events (
                    ts_utc, request_id, session_id, principal, tool, resource,
                    decision, policy_id, source_id, signals_json, prev_hash, hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    safe_ts,
                    safe_req,
                    safe_sess,
                    safe_principal,
                    safe_tool,
                    safe_resource,
                    safe_decision,
                    safe_policy,
                    safe_source,
                    signals_json,
                    prev_hash,
                    event_hash,
                ),
            )
            self._conn.commit()
            row_id = int(cursor.lastrowid or 0)

        return AuditEventRecord(
            id=row_id,
            ts_utc=safe_ts,
            request_id=safe_req,
            session_id=safe_sess,
            principal=safe_principal,
            tool=safe_tool,
            resource=safe_resource,
            decision=safe_decision,
            policy_id=safe_policy,
            source_id=safe_source,
            signals=serialized_signals,
            prev_hash=prev_hash,
            hash=event_hash,
        )

    def query_events(
        self,
        *,
        session_id: str | None = None,
        principal: str | None = None,
        limit: int = 200,
    ) -> list[AuditEventRecord]:
        """Query immutable audit records optionally filtered by session_id and/or principal."""
        safe_limit = max(1, min(limit, 1000))
        clean_session = session_id.strip() if session_id and session_id.strip() else None
        clean_principal = principal.strip() if principal and principal.strip() else None

        with self._lock:
            if clean_session is not None and clean_principal is not None:
                rows = self._conn.execute(
                    "SELECT * FROM audit_events WHERE session_id = ? AND principal = ? ORDER BY id DESC LIMIT ?",
                    (clean_session, clean_principal, safe_limit),
                ).fetchall()
            elif clean_session is not None:
                rows = self._conn.execute(
                    "SELECT * FROM audit_events WHERE session_id = ? ORDER BY id DESC LIMIT ?",
                    (clean_session, safe_limit),
                ).fetchall()
            elif clean_principal is not None:
                rows = self._conn.execute(
                    "SELECT * FROM audit_events WHERE principal = ? ORDER BY id DESC LIMIT ?",
                    (clean_principal, safe_limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM audit_events ORDER BY id DESC LIMIT ?",
                    (safe_limit,),
                ).fetchall()

        return [
            AuditEventRecord(
                id=int(r["id"]),
                ts_utc=str(r["ts_utc"]),
                request_id=str(r["request_id"]),
                session_id=str(r["session_id"]),
                principal=str(r["principal"]),
                tool=str(r["tool"]),
                resource=str(r["resource"]),
                decision=str(r["decision"]),
                policy_id=str(r["policy_id"]),
                source_id=str(r["source_id"]),
                signals=json.loads(str(r["signals_json"])),
                prev_hash=str(r["prev_hash"]),
                hash=str(r["hash"]),
            )
            for r in rows
        ]

    def verify_chain(self) -> AuditVerifyResult:
        """Re-compute the entire SHA-256 hash chain from genesis and detect any tampering."""
        with self._lock:
            rows = self._conn.execute("SELECT * FROM audit_events ORDER BY id ASC").fetchall()

        if not rows:
            return AuditVerifyResult(
                valid=True,
                checked_count=0,
                first_broken_id=None,
                reason="Audit log is empty; genesis integrity intact.",
            )

        expected_prev = GENESIS_HASH
        for count, r in enumerate(rows, start=1):
            row_id = int(r["id"])
            if str(r["prev_hash"]) != expected_prev:
                return AuditVerifyResult(
                    valid=False,
                    checked_count=count,
                    first_broken_id=row_id,
                    reason=f"Chain linkage mismatch at event id={row_id}.",
                )
            computed = _compute_event_hash(
                ts_utc=str(r["ts_utc"]),
                request_id=str(r["request_id"]),
                session_id=str(r["session_id"]),
                principal=str(r["principal"]),
                tool=str(r["tool"]),
                resource=str(r["resource"]),
                decision=str(r["decision"]),
                policy_id=str(r["policy_id"]),
                source_id=str(r["source_id"]),
                signals_json=str(r["signals_json"]),
                prev_hash=expected_prev,
            )
            if str(r["hash"]) != computed:
                return AuditVerifyResult(
                    valid=False,
                    checked_count=count,
                    first_broken_id=row_id,
                    reason=f"Payload hash tampering detected at event id={row_id}.",
                )
            expected_prev = computed

        return AuditVerifyResult(
            valid=True,
            checked_count=len(rows),
            first_broken_id=None,
            reason=f"Verified {len(rows)} hash-chained audit events successfully.",
        )

    def export_events(
        self,
        *,
        fmt: Literal["json", "csv"] = "json",
        session_id: str | None = None,
        principal: str | None = None,
    ) -> tuple[str, str]:
        """Export redacted audit trail as JSON or CSV, returning `(content_type, body)`."""
        events = list(reversed(self.query_events(session_id=session_id, principal=principal, limit=1000)))
        if fmt == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(
                [
                    "id",
                    "ts_utc",
                    "request_id",
                    "session_id",
                    "principal",
                    "tool",
                    "resource",
                    "decision",
                    "policy_id",
                    "source_id",
                    "signal_ids",
                    "prev_hash",
                    "hash",
                ]
            )
            for ev in events:
                sig_ids = ";".join(str(s.get("signal_id", "")) for s in ev.signals)
                writer.writerow(
                    [
                        str(ev.id),
                        _csv_safe(ev.ts_utc),
                        _csv_safe(ev.request_id),
                        _csv_safe(ev.session_id),
                        _csv_safe(ev.principal),
                        _csv_safe(ev.tool),
                        _csv_safe(ev.resource),
                        _csv_safe(ev.decision),
                        _csv_safe(ev.policy_id),
                        _csv_safe(ev.source_id),
                        _csv_safe(sig_ids),
                        ev.prev_hash,
                        ev.hash,
                    ]
                )
            return "text/csv; charset=utf-8", buf.getvalue()

        body = json.dumps([ev.model_dump(mode="json") for ev in events], indent=2)
        return "application/json", body

    def close(self) -> None:
        """Close SQLite connection explicitly."""
        with self._lock:
            self._conn.close()

    def __enter__(self) -> AuditLogStore:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

