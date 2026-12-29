from __future__ import annotations

import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from shared.models import (
    ApprovalCreateRequest,
    AuditEntry,
    HeartbeatRequest,
    PolicyBundle,
    PolicyUpdateRequest,
)
from shared.security import compute_audit_hash

GENESIS_HASH = "0" * 64


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class ControlPlaneDB:
    """SQLite (WAL mode) persistence for ShearPin Labs Control Plane v2."""

    def __init__(self, db_path: str | None = None) -> None:
        db_path = db_path or os.getenv("CP_DB_PATH", "control_plane.db")
        self.db_path = Path(db_path)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS agents (
                    agent_id TEXT PRIMARY KEY,
                    hostname TEXT NOT NULL,
                    os_name TEXT NOT NULL,
                    region_tag TEXT NOT NULL,
                    agent_version TEXT NOT NULL,
                    discovered_models_json TEXT NOT NULL,
                    policy_version INTEGER NOT NULL DEFAULT 1,
                    kill_switch INTEGER NOT NULL DEFAULT 0,
                    last_seen_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS policies (
                    version INTEGER PRIMARY KEY,
                    rules_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    created_by TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS approvals (
                    request_id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    user_goal TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    args_json TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    reason TEXT NOT NULL,
                    status TEXT NOT NULL,
                    reviewer_note TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    resolved_at TEXT
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent_id TEXT NOT NULL,
                    request_id TEXT,
                    tool_name TEXT NOT NULL,
                    args_json TEXT NOT NULL,
                    layer TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    reason TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );
                """
            )
            existing = conn.execute("SELECT COUNT(*) AS c FROM policies").fetchone()["c"]
            if existing == 0:
                default_bundle = PolicyBundle(version=1)
                conn.execute(
                    "INSERT INTO policies (version, rules_json, created_at, created_by) VALUES (?, ?, ?, ?)",
                    (1, default_bundle.model_dump_json(), _utc_now(), "system"),
                )

    def get_latest_policy(self) -> PolicyBundle:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT rules_json FROM policies ORDER BY version DESC LIMIT 1"
            ).fetchone()
            return PolicyBundle.model_validate_json(row["rules_json"])

    def list_policy_history(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT version, rules_json, created_at, created_by FROM policies ORDER BY version DESC LIMIT ?",
                (limit,),
            ).fetchall()
            out = []
            for r in rows:
                out.append({
                    "version": r["version"],
                    "bundle": json.loads(r["rules_json"]),
                    "created_at": r["created_at"],
                    "created_by": r["created_by"],
                })
            return out

    def publish_new_policy(self, req: PolicyUpdateRequest) -> PolicyBundle:
        current = self.get_latest_policy()
        next_version = current.version + 1
        updated_data = current.model_dump()
        updated_data["version"] = next_version
        for field in (
            "safe_read_only",
            "blocked_tools",
            "high_risk_tools",
            "dangerous_shell_patterns",
            "allowed_base_dir",
            "human_risk_threshold",
        ):
            val = getattr(req, field)
            if val is not None:
                updated_data[field] = val
        bundle = PolicyBundle.model_validate(updated_data)
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO policies (version, rules_json, created_at, created_by) VALUES (?, ?, ?, ?)",
                (next_version, bundle.model_dump_json(), _utc_now(), req.created_by),
            )
        return bundle

    def record_heartbeat(self, hb: HeartbeatRequest) -> dict[str, Any]:
        latest = self.get_latest_policy()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO agents (
                    agent_id, hostname, os_name, region_tag, agent_version,
                    discovered_models_json, policy_version, kill_switch, last_seen_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
                ON CONFLICT(agent_id) DO UPDATE SET
                    hostname=excluded.hostname,
                    os_name=excluded.os_name,
                    region_tag=excluded.region_tag,
                    agent_version=excluded.agent_version,
                    discovered_models_json=excluded.discovered_models_json,
                    last_seen_at=excluded.last_seen_at
                """,
                (
                    hb.agent_id,
                    hb.hostname,
                    hb.os_name,
                    hb.region_tag,
                    hb.agent_version,
                    json.dumps(hb.discovered_models),
                    latest.version,
                    _utc_now(),
                ),
            )
            row = conn.execute(
                "SELECT kill_switch FROM agents WHERE agent_id = ?", (hb.agent_id,)
            ).fetchone()
            return {
                "policy_version": latest.version,
                "kill_switch": bool(row["kill_switch"]),
            }

    def list_agents(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM agents ORDER BY last_seen_at DESC").fetchall()
            result = []
            for r in rows:
                d = dict(r)
                d["kill_switch"] = bool(d["kill_switch"])
                d["discovered_models"] = json.loads(d.pop("discovered_models_json"))
                result.append(d)
            return result

    def set_kill_switch(self, agent_id: str, enabled: bool) -> dict[str, Any] | None:
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE agents SET kill_switch = ? WHERE agent_id = ?",
                (1 if enabled else 0, agent_id),
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM agents WHERE agent_id = ?", (agent_id,)).fetchone()
            d = dict(row)
            d["kill_switch"] = bool(d["kill_switch"])
            d["discovered_models"] = json.loads(d.pop("discovered_models_json"))
            return d

    def create_approval(self, req: ApprovalCreateRequest) -> dict[str, Any]:
        req_id = f"req_{uuid.uuid4().hex[:8]}"
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO approvals (
                    request_id, agent_id, user_goal, tool_name, args_json,
                    risk_score, reason, status, reviewer_note, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDING', '', ?)
                """,
                (
                    req_id,
                    req.agent_id,
                    req.user_goal,
                    req.call.name,
                    json.dumps(req.call.args),
                    req.risk_score,
                    req.reason,
                    now,
                ),
            )
        return {"request_id": req_id, "status": "PENDING", "created_at": now}

    def list_approvals(self, status: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM approvals WHERE status = ? ORDER BY created_at DESC",
                    (status,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM approvals ORDER BY created_at DESC LIMIT 100"
                ).fetchall()
            result = []
            for r in rows:
                d = dict(r)
                d["args"] = json.loads(d.pop("args_json"))
                result.append(d)
            return result

    def get_approval(self, request_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM approvals WHERE request_id = ?", (request_id,)
            ).fetchone()
            return dict(row) if row else None

    def resolve_approval(
        self, request_id: str, approved: bool, reviewer_note: str = ""
    ) -> dict[str, Any] | None:
        status = "APPROVED" if approved else "DENIED"
        now = _utc_now()
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE approvals
                SET status = ?, reviewer_note = ?, resolved_at = ?
                WHERE request_id = ? AND status = 'PENDING'
                """,
                (status, reviewer_note, now, request_id),
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute(
                "SELECT * FROM approvals WHERE request_id = ?", (request_id,)
            ).fetchone()
            return dict(row)

    def insert_audit_batch(self, entries: list[AuditEntry]) -> int:
        if not entries:
            return 0
        with self._connect() as conn:
            last = conn.execute(
                "SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = last["entry_hash"] if last else GENESIS_HASH
            rows_to_insert = []
            for e in entries:
                rec = e.model_dump()
                entry_hash = compute_audit_hash(prev_hash, rec)
                rows_to_insert.append(
                    (
                        e.agent_id,
                        e.request_id,
                        e.tool_name,
                        json.dumps(e.args),
                        e.layer,
                        e.verdict,
                        e.risk_score,
                        e.reason,
                        e.timestamp,
                        prev_hash,
                        entry_hash,
                    )
                )
                prev_hash = entry_hash
            conn.executemany(
                """
                INSERT INTO audit_logs (
                    agent_id, request_id, tool_name, args_json,
                    layer, verdict, risk_score, reason, timestamp, prev_hash, entry_hash
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows_to_insert,
            )
        return len(entries)

    def verify_audit_chain(self) -> dict[str, Any]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY id ASC"
            ).fetchall()
        expected_prev = GENESIS_HASH
        for r in rows:
            rec = {
                "agent_id": r["agent_id"],
                "request_id": r["request_id"],
                "tool_name": r["tool_name"],
                "args": json.loads(r["args_json"]),
                "layer": r["layer"],
                "verdict": r["verdict"],
                "risk_score": r["risk_score"],
                "reason": r["reason"],
                "timestamp": r["timestamp"],
            }
            if r["prev_hash"] != expected_prev:
                return {"valid": False, "broken_at_id": r["id"], "checked": len(rows)}
            calc = compute_audit_hash(expected_prev, rec)
            if r["entry_hash"] != calc:
                return {"valid": False, "broken_at_id": r["id"], "checked": len(rows)}
            expected_prev = r["entry_hash"]
        return {"valid": True, "checked": len(rows), "head_hash": expected_prev}

    def list_audit_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            result = []
            for r in rows:
                d = dict(r)
                d["args"] = json.loads(d.pop("args_json"))
                result.append(d)
            return result
