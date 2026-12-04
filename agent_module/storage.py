"""SQLite task-state persistence with WAL mode, secret redaction, and explicit cleanup."""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

from agent_module.redaction import redact_secrets, redact_text, utc_now_iso


class TaskStateStore:
    """DAO for agent task state and paused approval workflows."""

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
        raise ValueError("Persistence supports sqlite:/// URLs.")

    def _init_schema(self) -> None:
        with self._lock:
            if self._db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS agent_tasks (
                    task_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    principal TEXT NOT NULL,
                    status TEXT NOT NULL,
                    pending_approval_id TEXT,
                    pending_request_id TEXT,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            self._conn.commit()

    def save_task(
        self,
        *,
        task_id: str,
        session_id: str,
        principal: str,
        status: str,
        pending_approval_id: str | None,
        pending_request_id: str | None,
        payload: dict[str, Any],
    ) -> None:
        """Persist redacted task state using UTC timestamps."""
        now_iso = utc_now_iso()
        redacted_payload = redact_secrets(payload)
        serialized = json.dumps(redacted_payload, default=str)

        with self._lock:
            existing = self._conn.execute(
                "SELECT created_at FROM agent_tasks WHERE task_id = ?",
                (task_id,),
            ).fetchone()
            created_at = str(existing["created_at"]) if existing else now_iso

            self._conn.execute(
                """
                INSERT INTO agent_tasks (
                    task_id, session_id, principal, status,
                    pending_approval_id, pending_request_id,
                    payload_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(task_id) DO UPDATE SET
                    status = excluded.status,
                    pending_approval_id = excluded.pending_approval_id,
                    pending_request_id = excluded.pending_request_id,
                    payload_json = excluded.payload_json,
                    updated_at = excluded.updated_at
                """,
                (
                    redact_text(task_id),
                    redact_text(session_id),
                    redact_text(principal),
                    status,
                    pending_approval_id,
                    pending_request_id,
                    serialized,
                    created_at,
                    now_iso,
                ),
            )
            self._conn.commit()

    def get_task(self, task_id: str) -> dict[str, Any] | None:
        """Retrieve a persisted redacted task record by task_id."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM agent_tasks WHERE task_id = ?",
                (task_id,),
            ).fetchone()
        if row is None:
            return None
        return {
            "task_id": str(row["task_id"]),
            "session_id": str(row["session_id"]),
            "principal": str(row["principal"]),
            "status": str(row["status"]),
            "pending_approval_id": row["pending_approval_id"],
            "pending_request_id": row["pending_request_id"],
            "payload": json.loads(str(row["payload_json"])),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def list_tasks(self, *, principal: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        """List redacted task summaries optionally scoped to a principal."""
        with self._lock:
            if principal:
                rows = self._conn.execute(
                    "SELECT * FROM agent_tasks WHERE principal = ? ORDER BY updated_at DESC LIMIT ?",
                    (principal, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM agent_tasks ORDER BY updated_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [
            {
                "task_id": str(r["task_id"]),
                "session_id": str(r["session_id"]),
                "principal": str(r["principal"]),
                "status": str(r["status"]),
                "pending_approval_id": r["pending_approval_id"],
                "pending_request_id": r["pending_request_id"],
                "created_at": str(r["created_at"]),
                "updated_at": str(r["updated_at"]),
            }
            for r in rows
        ]

    def close(self) -> None:
        """Close persistent SQLite connection explicitly."""
        with self._lock:
            self._conn.close()

    def __enter__(self) -> TaskStateStore:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()
