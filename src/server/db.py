from __future__ import annotations

import json
import os
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from shared.models import (
    AgentEnrollRequest,
    ApprovalCreateRequest,
    AuditEntry,
    HeartbeatRequest,
    PolicyBundle,
    PolicyUpdateRequest,
)
from shared.security import (
    compute_audit_hash,
    generate_secret_token,
    hash_secret_token,
    verify_secret_hash,
)

GENESIS_HASH = "0" * 64


def _utc_now_dt() -> datetime:
    return datetime.now(timezone.utc)


def _utc_now() -> str:
    return _utc_now_dt().isoformat()


class EnrollmentError(ValueError):
    """Raised when an enrollment token is invalid, expired, used, or mismatched."""


class ControlPlaneDB:
    """SQLite (WAL mode) persistence for ShearPin Labs Control Plane."""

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
                    discovered_mcp_json TEXT NOT NULL DEFAULT '[]',
                    detected_env_keys_json TEXT NOT NULL DEFAULT '[]',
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

                CREATE TABLE IF NOT EXISTS enrollment_tokens (
                    token_id TEXT PRIMARY KEY,
                    token_hash TEXT NOT NULL UNIQUE,
                    token_prefix TEXT NOT NULL,
                    agent_id TEXT,
                    created_by TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    used_at TEXT,
                    used_by_agent_id TEXT,
                    revoked INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS agent_keys (
                    key_id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    key_hash TEXT NOT NULL UNIQUE,
                    key_prefix TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    last_used_at TEXT,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    revoked_at TEXT
                );
                """
            )
            # Safe forward migration for existing v0.4.0 SQLite databases
            cols = {
                r["name"]
                for r in conn.execute("PRAGMA table_info(agents)").fetchall()
            }
            if "discovered_mcp_json" not in cols:
                conn.execute(
                    "ALTER TABLE agents ADD COLUMN discovered_mcp_json TEXT NOT NULL DEFAULT '[]'"
                )
            if "detected_env_keys_json" not in cols:
                conn.execute(
                    "ALTER TABLE agents ADD COLUMN detected_env_keys_json TEXT NOT NULL DEFAULT '[]'"
                )

            existing = conn.execute("SELECT COUNT(*) AS c FROM policies").fetchone()["c"]
            if existing == 0:
                default_bundle = PolicyBundle(version=1)
                conn.execute(
                    "INSERT INTO policies (version, rules_json, created_at, created_by) VALUES (?, ?, ?, ?)",
                    (1, default_bundle.model_dump_json(), _utc_now(), "system"),
                )

    def _hydrate_agent_row(self, row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["kill_switch"] = bool(d["kill_switch"])
        d["discovered_models"] = json.loads(d.pop("discovered_models_json"))
        d["discovered_mcp_servers"] = json.loads(
            d.pop("discovered_mcp_json", "[]") or "[]"
        )
        d["detected_api_key_envs"] = json.loads(
            d.pop("detected_env_keys_json", "[]") or "[]"
        )
        return d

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
            return [
                {
                    "version": r["version"],
                    "bundle": json.loads(r["rules_json"]),
                    "created_at": r["created_at"],
                    "created_by": r["created_by"],
                }
                for r in rows
            ]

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
                    discovered_models_json, discovered_mcp_json, detected_env_keys_json,
                    policy_version, kill_switch, last_seen_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
                ON CONFLICT(agent_id) DO UPDATE SET
                    hostname=excluded.hostname,
                    os_name=excluded.os_name,
                    region_tag=excluded.region_tag,
                    agent_version=excluded.agent_version,
                    discovered_models_json=excluded.discovered_models_json,
                    discovered_mcp_json=excluded.discovered_mcp_json,
                    detected_env_keys_json=excluded.detected_env_keys_json,
                    policy_version=excluded.policy_version,
                    last_seen_at=excluded.last_seen_at
                """,
                (
                    hb.agent_id,
                    hb.hostname,
                    hb.os_name,
                    hb.region_tag,
                    hb.agent_version,
                    json.dumps(hb.discovered_models),
                    json.dumps(hb.discovered_mcp_servers),
                    json.dumps(hb.detected_api_key_envs),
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
            return [self._hydrate_agent_row(r) for r in rows]

    def set_kill_switch(self, agent_id: str, enabled: bool) -> dict[str, Any] | None:
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE agents SET kill_switch = ? WHERE agent_id = ?",
                (1 if enabled else 0, agent_id),
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM agents WHERE agent_id = ?", (agent_id,)).fetchone()
            return self._hydrate_agent_row(row)

    # ---------------------------------------------------------
    # Enrollment Tokens & Per-Agent Unique API Keys
    # ---------------------------------------------------------
    def create_enrollment_token(
        self,
        agent_id: str | None = None,
        expires_in_hours: int = 24,
        created_by: str = "admin",
    ) -> dict[str, Any]:
        token_id = f"enr_{uuid.uuid4().hex[:8]}"
        raw_token = generate_secret_token("sp_enr_")
        token_hash = hash_secret_token(raw_token)
        token_prefix = raw_token[:14]
        now_dt = _utc_now_dt()
        expires_at = (now_dt + timedelta(hours=expires_in_hours)).isoformat()
        created_at = now_dt.isoformat()
        locked_agent = agent_id.strip() if isinstance(agent_id, str) and agent_id.strip() else None

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO enrollment_tokens (
                    token_id, token_hash, token_prefix, agent_id,
                    created_by, created_at, expires_at, revoked
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (
                    token_id,
                    token_hash,
                    token_prefix,
                    locked_agent,
                    created_by,
                    created_at,
                    expires_at,
                ),
            )
        return {
            "token_id": token_id,
            "token": raw_token,
            "token_prefix": token_prefix,
            "agent_id": locked_agent,
            "created_by": created_by,
            "created_at": created_at,
            "expires_at": expires_at,
        }

    def list_enrollment_tokens(self, limit: int = 50) -> list[dict[str, Any]]:
        now_dt = _utc_now_dt()
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT token_id, token_prefix, agent_id, created_by,
                       created_at, expires_at, used_at, used_by_agent_id, revoked
                FROM enrollment_tokens
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["revoked"] = bool(d["revoked"])
            if d["revoked"]:
                status = "REVOKED"
            elif d["used_at"]:
                status = "USED"
            elif datetime.fromisoformat(d["expires_at"]) < now_dt:
                status = "EXPIRED"
            else:
                status = "ACTIVE"
            d["status"] = status
            out.append(d)
        return out

    def revoke_enrollment_token(self, token_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE enrollment_tokens SET revoked = 1 WHERE token_id = ?",
                (token_id,),
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute(
                """
                SELECT token_id, token_prefix, agent_id, created_by,
                       created_at, expires_at, used_at, used_by_agent_id, revoked
                FROM enrollment_tokens WHERE token_id = ?
                """,
                (token_id,),
            ).fetchone()
            d = dict(row)
            d["revoked"] = bool(d["revoked"])
            return d

    def redeem_enrollment_token(self, req: AgentEnrollRequest) -> dict[str, Any]:
        agent_id = req.agent_id.strip()
        if not agent_id:
            raise EnrollmentError("agent_id must not be empty")
        token_hash = hash_secret_token(req.enrollment_token)
        now_dt = _utc_now_dt()
        now_iso = now_dt.isoformat()

        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM enrollment_tokens WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
            if not row or not verify_secret_hash(req.enrollment_token, row["token_hash"]):
                raise EnrollmentError("Invalid enrollment token")
            if row["revoked"]:
                raise EnrollmentError("Enrollment token has been revoked")
            if row["used_at"] is not None:
                raise EnrollmentError("Enrollment token has already been used")
            if datetime.fromisoformat(row["expires_at"]) < now_dt:
                raise EnrollmentError("Enrollment token has expired")
            if row["agent_id"] and row["agent_id"] != agent_id:
                raise EnrollmentError(
                    f"Enrollment token is locked to agent_id '{row['agent_id']}'"
                )

            # Atomically consume single-use token
            cur = conn.execute(
                """
                UPDATE enrollment_tokens
                SET used_at = ?, used_by_agent_id = ?
                WHERE token_id = ? AND used_at IS NULL AND revoked = 0
                """,
                (now_iso, agent_id, row["token_id"]),
            )
            if cur.rowcount == 0:
                raise EnrollmentError("Enrollment token has already been used")

            key_id = f"key_{uuid.uuid4().hex[:8]}"
            raw_key = generate_secret_token("sp_agt_")
            key_hash = hash_secret_token(raw_key)
            key_prefix = raw_key[:14]

            conn.execute(
                """
                INSERT INTO agent_keys (
                    key_id, agent_id, key_hash, key_prefix, created_at, revoked
                )
                VALUES (?, ?, ?, ?, ?, 0)
                """,
                (key_id, agent_id, key_hash, key_prefix, now_iso),
            )

        return {
            "agent_id": agent_id,
            "key_id": key_id,
            "api_key": raw_key,
            "key_prefix": key_prefix,
        }

    def authenticate_agent_key(self, raw_key: str) -> dict[str, Any] | None:
        if not raw_key:
            return None
        key_hash = hash_secret_token(raw_key)
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT key_id, agent_id, key_hash, key_prefix
                FROM agent_keys
                WHERE key_hash = ? AND revoked = 0
                """,
                (key_hash,),
            ).fetchone()
            if not row or not verify_secret_hash(raw_key, row["key_hash"]):
                return None
            conn.execute(
                "UPDATE agent_keys SET last_used_at = ? WHERE key_id = ?",
                (_utc_now(), row["key_id"]),
            )
            return {
                "key_id": row["key_id"],
                "agent_id": row["agent_id"],
                "key_prefix": row["key_prefix"],
            }

    def list_agent_keys(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT key_id, agent_id, key_prefix, created_at,
                       last_used_at, revoked, revoked_at
                FROM agent_keys
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["revoked"] = bool(d["revoked"])
            out.append(d)
        return out

    def revoke_agent_key(self, key_id: str) -> dict[str, Any] | None:
        now = _utc_now()
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE agent_keys SET revoked = 1, revoked_at = ? WHERE key_id = ?",
                (now, key_id),
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute(
                """
                SELECT key_id, agent_id, key_prefix, created_at,
                       last_used_at, revoked, revoked_at
                FROM agent_keys WHERE key_id = ?
                """,
                (key_id,),
            ).fetchone()
            d = dict(row)
            d["revoked"] = bool(d["revoked"])
            return d

    # ---------------------------------------------------------
    # Approvals & Tamper-Evident Audit Ledger
    # ---------------------------------------------------------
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


def create_control_plane_db(
    database_url: str | None = None,
    db_path: str | None = None,
    auto_create: bool = True,
) -> Any:
    """Instantiate PostgreSQL/SQLAlchemy backend when `CP_DATABASE_URL` is set, else SQLite WAL."""
    url = (
        database_url
        if database_url is not None
        else os.getenv("CP_DATABASE_URL", "").strip()
    )
    if url:
        from .storage_sqlalchemy import SQLAlchemyControlPlaneDB

        return SQLAlchemyControlPlaneDB(database_url=url, auto_create=auto_create)
    return ControlPlaneDB(db_path=db_path)
