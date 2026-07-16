from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .config import Settings
from .utils import ensure_parent


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_now_db() -> str:
    return _utc_now().replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _lease_until(seconds: int) -> str:
    return (_utc_now() + timedelta(seconds=seconds)).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _normalize_jsonish(raw: str) -> Any:
    text = raw.strip()
    if not text:
        return {}
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {"raw": text}


def _normalize_tags(raw: str) -> list[str]:
    tags: list[str] = []
    for item in raw.replace(",", "\n").splitlines():
        value = item.strip()
        if value:
            tags.append(value)
    return tags


@dataclass(frozen=True)
class SharedTaskDecision:
    success: bool
    message: str
    task_id: int | None = None
    stolen_stale_task_id: int | None = None


class SharedStateStore:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.db_path = settings.workspace_root / "intel" / "shared_state.db"
        ensure_parent(self.db_path)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=30000")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS shared_intel (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target_ip TEXT NOT NULL,
                    port INTEGER,
                    service TEXT,
                    finding_type TEXT NOT NULL,
                    severity TEXT,
                    details TEXT NOT NULL DEFAULT '{}',
                    source_agent TEXT,
                    status TEXT NOT NULL DEFAULT 'NEW',
                    tags TEXT NOT NULL DEFAULT '[]',
                    fingerprint TEXT NOT NULL DEFAULT '',
                    timestamp TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS active_tasks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target_ip TEXT NOT NULL,
                    action TEXT NOT NULL,
                    task_key TEXT NOT NULL,
                    assigned_agent TEXT NOT NULL,
                    status TEXT NOT NULL,
                    lease_expires_at TEXT NOT NULL,
                    metadata TEXT NOT NULL DEFAULT '{}',
                    result TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS agent_presence (
                    agent_name TEXT PRIMARY KEY,
                    role TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'IDLE',
                    current_task_id INTEGER,
                    last_seen_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    metadata TEXT NOT NULL DEFAULT '{}',
                    FOREIGN KEY(current_task_id) REFERENCES active_tasks(id)
                );

                CREATE TABLE IF NOT EXISTS agent_messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    sender_agent TEXT NOT NULL,
                    recipient_agent TEXT NOT NULL,
                    subject TEXT NOT NULL DEFAULT '',
                    message_type TEXT NOT NULL DEFAULT 'INFO',
                    body TEXT NOT NULL DEFAULT '',
                    related_task_id INTEGER,
                    related_target_ip TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'NEW',
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    read_at TEXT NOT NULL DEFAULT '',
                    metadata TEXT NOT NULL DEFAULT '{}',
                    FOREIGN KEY(related_task_id) REFERENCES active_tasks(id)
                );

                CREATE INDEX IF NOT EXISTS idx_shared_intel_target ON shared_intel(target_ip);
                CREATE INDEX IF NOT EXISTS idx_shared_intel_service ON shared_intel(service);
                CREATE INDEX IF NOT EXISTS idx_shared_intel_type ON shared_intel(finding_type);
                CREATE INDEX IF NOT EXISTS idx_active_tasks_target ON active_tasks(target_ip);
                CREATE INDEX IF NOT EXISTS idx_active_tasks_agent ON active_tasks(assigned_agent);
                CREATE INDEX IF NOT EXISTS idx_agent_messages_recipient ON agent_messages(recipient_agent, status, created_at);
                CREATE INDEX IF NOT EXISTS idx_agent_messages_task ON agent_messages(related_task_id);
                CREATE UNIQUE INDEX IF NOT EXISTS ux_active_task_running
                ON active_tasks(task_key)
                WHERE status = 'RUNNING';
                """
            )

    def publish_intel(
        self,
        *,
        target_ip: str,
        port: int | None,
        service: str,
        finding_type: str,
        severity: str,
        details_json: str,
        source_agent: str,
        status: str,
        tags: str,
        fingerprint: str,
    ) -> dict[str, Any]:
        now = _utc_now_db()
        details = _normalize_jsonish(details_json)
        tag_list = _normalize_tags(tags)
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO shared_intel (
                    target_ip, port, service, finding_type, severity, details,
                    source_agent, status, tags, fingerprint, timestamp, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    target_ip.strip(),
                    port,
                    service.strip(),
                    finding_type.strip(),
                    severity.strip() or "INFO",
                    json.dumps(details, ensure_ascii=True),
                    source_agent.strip(),
                    status.strip() or "NEW",
                    json.dumps(tag_list, ensure_ascii=True),
                    fingerprint.strip(),
                    now,
                    now,
                ),
            )
            intel_id = int(cursor.lastrowid)
        return {
            "intel_id": intel_id,
            "target_ip": target_ip.strip(),
            "finding_type": finding_type.strip(),
            "service": service.strip(),
            "severity": severity.strip() or "INFO",
            "source_agent": source_agent.strip(),
            "status": status.strip() or "NEW",
            "tags": tag_list,
            "timestamp": now,
        }

    def query_intel(
        self,
        *,
        target_ip: str = "",
        service: str = "",
        finding_type: str = "",
        severity: str = "",
        status: str = "",
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM shared_intel WHERE 1=1"
        params: list[Any] = []
        if target_ip.strip():
            query += " AND target_ip = ?"
            params.append(target_ip.strip())
        if service.strip():
            query += " AND service = ?"
            params.append(service.strip())
        if finding_type.strip():
            query += " AND finding_type = ?"
            params.append(finding_type.strip())
        if severity.strip():
            query += " AND severity = ?"
            params.append(severity.strip())
        if status.strip():
            query += " AND status = ?"
            params.append(status.strip())
        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(max(1, min(limit, 500)))
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [self._intel_row_to_dict(row) for row in rows]

    def claim_task(
        self,
        *,
        target_ip: str,
        action: str,
        assigned_agent: str,
        lease_seconds: int,
        metadata_json: str,
        allow_steal_stale: bool,
    ) -> SharedTaskDecision:
        now = _utc_now_db()
        task_key = self._task_key(target_ip, action)
        metadata = _normalize_jsonish(metadata_json)
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                """
                SELECT id, assigned_agent, lease_expires_at
                FROM active_tasks
                WHERE task_key = ? AND status = 'RUNNING'
                """,
                (task_key,),
            ).fetchone()
            stolen_task_id: int | None = None
            if row:
                lease_expires_at = row["lease_expires_at"] or ""
                stale = bool(lease_expires_at and lease_expires_at < now)
                if not stale or not allow_steal_stale:
                    conn.rollback()
                    return SharedTaskDecision(
                        success=False,
                        message=f"task already running for {task_key} by {row['assigned_agent']}",
                    )
                stolen_task_id = int(row["id"])
                conn.execute(
                    """
                    UPDATE active_tasks
                    SET status = 'STALE', updated_at = ?, result = ?
                    WHERE id = ?
                    """,
                    (
                        now,
                        json.dumps({"reason": "stolen_after_stale_lease"}, ensure_ascii=True),
                        stolen_task_id,
                    ),
                )
            cursor = conn.execute(
                """
                INSERT INTO active_tasks (
                    target_ip, action, task_key, assigned_agent, status,
                    lease_expires_at, metadata, result, created_at, updated_at
                ) VALUES (?, ?, ?, ?, 'RUNNING', ?, ?, '{}', ?, ?)
                """,
                (
                    target_ip.strip(),
                    action.strip(),
                    task_key,
                    assigned_agent.strip(),
                    _lease_until(max(30, lease_seconds)),
                    json.dumps(metadata, ensure_ascii=True),
                    now,
                    now,
                ),
            )
            task_id = int(cursor.lastrowid)
            conn.commit()
        return SharedTaskDecision(
            success=True,
            message=f"task claimed by {assigned_agent.strip()}",
            task_id=task_id,
            stolen_stale_task_id=stolen_task_id,
        )

    def heartbeat_task(self, *, task_id: int, assigned_agent: str, lease_seconds: int) -> dict[str, Any]:
        now = _utc_now_db()
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT id, assigned_agent, status
                FROM active_tasks
                WHERE id = ?
                """,
                (task_id,),
            ).fetchone()
            if not row:
                return {"success": False, "message": f"task {task_id} not found"}
            if row["assigned_agent"] != assigned_agent.strip():
                return {"success": False, "message": f"task {task_id} owned by {row['assigned_agent']}"}
            if row["status"] != "RUNNING":
                return {"success": False, "message": f"task {task_id} is {row['status']}"}
            lease_expires_at = _lease_until(max(30, lease_seconds))
            conn.execute(
                """
                UPDATE active_tasks
                SET lease_expires_at = ?, updated_at = ?
                WHERE id = ?
                """,
                (lease_expires_at, now, task_id),
            )
        return {"success": True, "message": "heartbeat updated", "task_id": task_id, "lease_expires_at": lease_expires_at}

    def complete_task(self, *, task_id: int, assigned_agent: str, status: str, result_json: str) -> dict[str, Any]:
        final_status = status.strip().upper() or "COMPLETED"
        if final_status not in {"COMPLETED", "FAILED", "CANCELLED"}:
            final_status = "COMPLETED"
        now = _utc_now_db()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, assigned_agent FROM active_tasks WHERE id = ?",
                (task_id,),
            ).fetchone()
            if not row:
                return {"success": False, "message": f"task {task_id} not found"}
            if row["assigned_agent"] != assigned_agent.strip():
                return {"success": False, "message": f"task {task_id} owned by {row['assigned_agent']}"}
            conn.execute(
                """
                UPDATE active_tasks
                SET status = ?, result = ?, updated_at = ?, lease_expires_at = ?
                WHERE id = ?
                """,
                (
                    final_status,
                    json.dumps(_normalize_jsonish(result_json), ensure_ascii=True),
                    now,
                    now,
                    task_id,
                ),
            )
        return {"success": True, "message": f"task {task_id} marked {final_status}", "task_id": task_id, "status": final_status}

    def list_tasks(self, *, status: str = "", assigned_agent: str = "", target_ip: str = "", limit: int = 100) -> list[dict[str, Any]]:
        query = "SELECT * FROM active_tasks WHERE 1=1"
        params: list[Any] = []
        if status.strip():
            query += " AND status = ?"
            params.append(status.strip().upper())
        if assigned_agent.strip():
            query += " AND assigned_agent = ?"
            params.append(assigned_agent.strip())
        if target_ip.strip():
            query += " AND target_ip = ?"
            params.append(target_ip.strip())
        query += " ORDER BY updated_at DESC LIMIT ?"
        params.append(max(1, min(limit, 500)))
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [self._task_row_to_dict(row) for row in rows]

    def upsert_presence(
        self,
        *,
        agent_name: str,
        role: str,
        status: str,
        current_task_id: int | None,
        metadata_json: str,
    ) -> dict[str, Any]:
        now = _utc_now_db()
        metadata = _normalize_jsonish(metadata_json)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO agent_presence (
                    agent_name, role, status, current_task_id, last_seen_at, metadata
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(agent_name) DO UPDATE SET
                    role = excluded.role,
                    status = excluded.status,
                    current_task_id = excluded.current_task_id,
                    last_seen_at = excluded.last_seen_at,
                    metadata = excluded.metadata
                """,
                (
                    agent_name.strip(),
                    role.strip(),
                    status.strip().upper() or "IDLE",
                    current_task_id,
                    now,
                    json.dumps(metadata, ensure_ascii=True),
                ),
            )
        return {
            "agent_name": agent_name.strip(),
            "role": role.strip(),
            "status": status.strip().upper() or "IDLE",
            "current_task_id": current_task_id,
            "last_seen_at": now,
            "metadata": metadata,
        }

    def list_presence(self, *, stale_after_seconds: int = 3600) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM agent_presence ORDER BY last_seen_at DESC").fetchall()
        now = _utc_now()
        matches: list[dict[str, Any]] = []
        for row in rows:
            last_seen_raw = row["last_seen_at"] or ""
            is_stale = False
            if last_seen_raw:
                parsed = datetime.fromisoformat(last_seen_raw.replace("Z", "+00:00"))
                is_stale = (now - parsed).total_seconds() > stale_after_seconds
            matches.append(
                {
                    "agent_name": row["agent_name"],
                    "role": row["role"],
                    "status": row["status"],
                    "current_task_id": row["current_task_id"],
                    "last_seen_at": row["last_seen_at"],
                    "metadata": _normalize_jsonish(row["metadata"] or "{}"),
                    "is_stale": is_stale,
                }
            )
        return matches

    def post_message(
        self,
        *,
        sender_agent: str,
        recipient_agent: str,
        subject: str,
        message_type: str,
        body: str,
        related_task_id: int | None,
        related_target_ip: str,
        metadata_json: str,
    ) -> dict[str, Any]:
        now = _utc_now_db()
        metadata = _normalize_jsonish(metadata_json)
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO agent_messages (
                    sender_agent, recipient_agent, subject, message_type, body,
                    related_task_id, related_target_ip, status, created_at, read_at, metadata
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'NEW', ?, '', ?)
                """,
                (
                    sender_agent.strip(),
                    recipient_agent.strip(),
                    subject.strip(),
                    message_type.strip().upper() or "INFO",
                    body,
                    related_task_id,
                    related_target_ip.strip(),
                    now,
                    json.dumps(metadata, ensure_ascii=True),
                ),
            )
            message_id = int(cursor.lastrowid)
        return {
            "message_id": message_id,
            "sender_agent": sender_agent.strip(),
            "recipient_agent": recipient_agent.strip(),
            "subject": subject.strip(),
            "message_type": message_type.strip().upper() or "INFO",
            "related_task_id": related_task_id,
            "related_target_ip": related_target_ip.strip(),
            "status": "NEW",
            "created_at": now,
        }

    def fetch_messages(
        self,
        *,
        recipient_agent: str,
        status: str = "",
        message_type: str = "",
        mark_read: bool = False,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM agent_messages WHERE recipient_agent = ?"
        params: list[Any] = [recipient_agent.strip()]
        if status.strip():
            query += " AND status = ?"
            params.append(status.strip().upper())
        if message_type.strip():
            query += " AND message_type = ?"
            params.append(message_type.strip().upper())
        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(max(1, min(limit, 500)))
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
            matches = [self._message_row_to_dict(row) for row in rows]
            if mark_read and matches:
                now = _utc_now_db()
                ids = [row["id"] for row in rows]
                placeholders = ",".join("?" for _ in ids)
                conn.execute(
                    f"UPDATE agent_messages SET status = 'READ', read_at = ? WHERE id IN ({placeholders})",
                    [now, *ids],
                )
                for item in matches:
                    item["status"] = "READ"
                    item["read_at"] = now
        return matches

    def ack_message(self, *, message_id: int, recipient_agent: str, status: str) -> dict[str, Any]:
        final_status = status.strip().upper() or "ACKED"
        if final_status not in {"READ", "ACKED", "DONE"}:
            final_status = "ACKED"
        now = _utc_now_db()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, recipient_agent FROM agent_messages WHERE id = ?",
                (message_id,),
            ).fetchone()
            if not row:
                return {"success": False, "message": f"message {message_id} not found"}
            if row["recipient_agent"] != recipient_agent.strip():
                return {"success": False, "message": f"message {message_id} belongs to {row['recipient_agent']}"}
            conn.execute(
                "UPDATE agent_messages SET status = ?, read_at = ? WHERE id = ?",
                (final_status, now, message_id),
            )
        return {"success": True, "message": f"message {message_id} marked {final_status}", "message_id": message_id, "status": final_status}

    def overview(self) -> dict[str, Any]:
        with self._connect() as conn:
            intel_count = conn.execute("SELECT COUNT(*) FROM shared_intel").fetchone()[0]
            new_count = conn.execute("SELECT COUNT(*) FROM shared_intel WHERE status = 'NEW'").fetchone()[0]
            running_count = conn.execute("SELECT COUNT(*) FROM active_tasks WHERE status = 'RUNNING'").fetchone()[0]
            stale_count = conn.execute("SELECT COUNT(*) FROM active_tasks WHERE status = 'STALE'").fetchone()[0]
            presence_count = conn.execute("SELECT COUNT(*) FROM agent_presence").fetchone()[0]
            unread_messages = conn.execute("SELECT COUNT(*) FROM agent_messages WHERE status = 'NEW'").fetchone()[0]
            by_severity_rows = conn.execute(
                "SELECT COALESCE(severity, 'UNKNOWN') AS severity, COUNT(*) AS total FROM shared_intel GROUP BY COALESCE(severity, 'UNKNOWN')"
            ).fetchall()
        return {
            "db_path": str(self.db_path),
            "intel_total": intel_count,
            "intel_new": new_count,
            "tasks_running": running_count,
            "tasks_stale": stale_count,
            "agents_known": presence_count,
            "messages_unread": unread_messages,
            "by_severity": {row["severity"]: row["total"] for row in by_severity_rows},
        }

    def _task_key(self, target_ip: str, action: str) -> str:
        return f"{target_ip.strip()}::{action.strip()}"

    def _intel_row_to_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "target_ip": row["target_ip"],
            "port": row["port"],
            "service": row["service"],
            "finding_type": row["finding_type"],
            "severity": row["severity"],
            "details": _normalize_jsonish(row["details"] or "{}"),
            "source_agent": row["source_agent"],
            "status": row["status"],
            "tags": _normalize_jsonish(row["tags"] or "[]"),
            "fingerprint": row["fingerprint"],
            "timestamp": row["timestamp"],
            "updated_at": row["updated_at"],
        }

    def _task_row_to_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "target_ip": row["target_ip"],
            "action": row["action"],
            "task_key": row["task_key"],
            "assigned_agent": row["assigned_agent"],
            "status": row["status"],
            "lease_expires_at": row["lease_expires_at"],
            "metadata": _normalize_jsonish(row["metadata"] or "{}"),
            "result": _normalize_jsonish(row["result"] or "{}"),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _message_row_to_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "sender_agent": row["sender_agent"],
            "recipient_agent": row["recipient_agent"],
            "subject": row["subject"],
            "message_type": row["message_type"],
            "body": row["body"],
            "related_task_id": row["related_task_id"],
            "related_target_ip": row["related_target_ip"],
            "status": row["status"],
            "created_at": row["created_at"],
            "read_at": row["read_at"],
            "metadata": _normalize_jsonish(row["metadata"] or "{}"),
        }
