from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from shared.models import AuditEntry, PolicyBundle


class LocalStore:
    """Offline-first SQLite buffer for the latest policy bundle and unsent audit logs."""

    def __init__(self, db_path: str = "agent_local.db") -> None:
        self.db_path = Path(db_path)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS policy_cache (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    version INTEGER NOT NULL,
                    bundle_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_outbox (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    payload_json TEXT NOT NULL
                )
                """
            )

    def save_policy(self, bundle: PolicyBundle) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO policy_cache (id, version, bundle_json)
                VALUES (1, ?, ?)
                ON CONFLICT(id) DO UPDATE SET version=excluded.version, bundle_json=excluded.bundle_json
                """,
                (bundle.version, bundle.model_dump_json()),
            )

    def load_policy(self) -> PolicyBundle | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT bundle_json FROM policy_cache WHERE id = 1"
            ).fetchone()
            if not row:
                return None
            return PolicyBundle.model_validate_json(row["bundle_json"])

    def buffer_audit(self, entry: AuditEntry) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO audit_outbox (payload_json) VALUES (?)",
                (entry.model_dump_json(),),
            )

    def pop_audit_batch(self, limit: int = 50) -> tuple[list[int], list[AuditEntry]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, payload_json FROM audit_outbox ORDER BY id ASC LIMIT ?",
                (limit,),
            ).fetchall()
            ids = [int(r["id"]) for r in rows]
            entries = [AuditEntry.model_validate_json(r["payload_json"]) for r in rows]
            return ids, entries

    def delete_audit_ids(self, ids: list[int]) -> None:
        if not ids:
            return
        placeholders = ",".join("?" for _ in ids)
        with self._connect() as conn:
            conn.execute(
                f"DELETE FROM audit_outbox WHERE id IN ({placeholders})", ids
            )
