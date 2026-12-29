from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import (
    Column,
    Index,
    Integer,
    MetaData,
    Table,
    Text,
    create_engine,
    desc,
    event,
    func,
    insert,
    select,
    text,
    update,
)
from sqlalchemy.engine import Engine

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

from .db import GENESIS_HASH, EnrollmentError

metadata = MetaData()

agents_table = Table(
    "agents",
    metadata,
    Column("agent_id", Text, primary_key=True),
    Column("hostname", Text, nullable=False),
    Column("os_name", Text, nullable=False),
    Column("region_tag", Text, nullable=False),
    Column("agent_version", Text, nullable=False),
    Column("discovered_models_json", Text, nullable=False),
    Column("discovered_mcp_json", Text, nullable=False, server_default="[]"),
    Column("detected_env_keys_json", Text, nullable=False, server_default="[]"),
    Column("policy_version", Integer, nullable=False, server_default="1"),
    Column("kill_switch", Integer, nullable=False, server_default="0"),
    Column("last_seen_at", Text, nullable=False),
)

policies_table = Table(
    "policies",
    metadata,
    Column("version", Integer, primary_key=True),
    Column("rules_json", Text, nullable=False),
    Column("created_at", Text, nullable=False),
    Column("created_by", Text, nullable=False),
)

approvals_table = Table(
    "approvals",
    metadata,
    Column("request_id", Text, primary_key=True),
    Column("agent_id", Text, nullable=False),
    Column("user_goal", Text, nullable=False),
    Column("tool_name", Text, nullable=False),
    Column("args_json", Text, nullable=False),
    Column("risk_score", Integer, nullable=False),
    Column("reason", Text, nullable=False),
    Column("status", Text, nullable=False),
    Column("reviewer_note", Text, nullable=False, server_default=""),
    Column("created_at", Text, nullable=False),
    Column("resolved_at", Text, nullable=True),
    Index("ix_approvals_status", "status"),
    Index("ix_approvals_agent_id", "agent_id"),
)

audit_logs_table = Table(
    "audit_logs",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("agent_id", Text, nullable=False),
    Column("request_id", Text, nullable=True),
    Column("tool_name", Text, nullable=False),
    Column("args_json", Text, nullable=False),
    Column("layer", Text, nullable=False),
    Column("verdict", Text, nullable=False),
    Column("risk_score", Integer, nullable=False),
    Column("reason", Text, nullable=False),
    Column("timestamp", Text, nullable=False),
    Column("prev_hash", Text, nullable=False),
    Column("entry_hash", Text, nullable=False),
    Index("ix_audit_logs_agent_id", "agent_id"),
)

enrollment_tokens_table = Table(
    "enrollment_tokens",
    metadata,
    Column("token_id", Text, primary_key=True),
    Column("token_hash", Text, nullable=False, unique=True),
    Column("token_prefix", Text, nullable=False),
    Column("agent_id", Text, nullable=True),
    Column("created_by", Text, nullable=False),
    Column("created_at", Text, nullable=False),
    Column("expires_at", Text, nullable=False),
    Column("used_at", Text, nullable=True),
    Column("used_by_agent_id", Text, nullable=True),
    Column("revoked", Integer, nullable=False, server_default="0"),
)

agent_keys_table = Table(
    "agent_keys",
    metadata,
    Column("key_id", Text, primary_key=True),
    Column("agent_id", Text, nullable=False),
    Column("key_hash", Text, nullable=False, unique=True),
    Column("key_prefix", Text, nullable=False),
    Column("created_at", Text, nullable=False),
    Column("last_used_at", Text, nullable=True),
    Column("revoked", Integer, nullable=False, server_default="0"),
    Column("revoked_at", Text, nullable=True),
    Index("ix_agent_keys_agent_id", "agent_id"),
)

# Dedicated transaction advisory lock key for linearizing PostgreSQL audit hash chains
_PG_AUDIT_CHAIN_LOCK_ID = 739182465


def _utc_now_dt() -> datetime:
    return datetime.now(timezone.utc)


def _utc_now() -> str:
    return _utc_now_dt().isoformat()


def normalize_database_url(url: str) -> str:
    """Normalize standard postgres:// or postgresql:// URLs to use psycopg v3."""
    trimmed = url.strip()
    if trimmed.startswith("postgres://"):
        return "postgresql+psycopg://" + trimmed[len("postgres://") :]
    if trimmed.startswith("postgresql://"):
        return "postgresql+psycopg://" + trimmed[len("postgresql://") :]
    return trimmed


class SQLAlchemyControlPlaneDB:
    """Production SQLAlchemy 2.0 persistence supporting PostgreSQL and SQLite."""

    def __init__(self, database_url: str, auto_create: bool = True) -> None:
        self.database_url = normalize_database_url(database_url)
        connect_args: dict[str, Any] = {}
        if self.database_url.startswith("sqlite"):
            connect_args["check_same_thread"] = False
        self.engine: Engine = create_engine(
            self.database_url,
            future=True,
            pool_pre_ping=True,
            connect_args=connect_args,
        )
        if self.engine.dialect.name == "sqlite":
            @event.listens_for(self.engine, "connect")
            def _set_sqlite_wal(dbapi_connection: Any, _connection_record: Any) -> None:
                cursor = dbapi_connection.cursor()
                cursor.execute("PRAGMA journal_mode=WAL;")
                cursor.close()

        if auto_create:
            metadata.create_all(self.engine)
        self._ensure_seed_policy()

    def _ensure_seed_policy(self) -> None:
        with self.engine.begin() as conn:
            count = conn.execute(select(func.count()).select_from(policies_table)).scalar_one()
            if count == 0:
                default_bundle = PolicyBundle(version=1)
                conn.execute(
                    insert(policies_table).values(
                        version=1,
                        rules_json=default_bundle.model_dump_json(),
                        created_at=_utc_now(),
                        created_by="system",
                    )
                )

    @staticmethod
    def _hydrate_agent_row(row: Any) -> dict[str, Any]:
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
        with self.engine.connect() as conn:
            row = conn.execute(
                select(policies_table.c.rules_json)
                .order_by(desc(policies_table.c.version))
                .limit(1)
            ).first()
            return PolicyBundle.model_validate_json(row.rules_json)

    def list_policy_history(self, limit: int = 20) -> list[dict[str, Any]]:
        with self.engine.connect() as conn:
            rows = conn.execute(
                select(
                    policies_table.c.version,
                    policies_table.c.rules_json,
                    policies_table.c.created_at,
                    policies_table.c.created_by,
                )
                .order_by(desc(policies_table.c.version))
                .limit(limit)
            ).mappings().all()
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
        with self.engine.begin() as conn:
            row = conn.execute(
                select(policies_table.c.rules_json)
                .order_by(desc(policies_table.c.version))
                .limit(1)
            ).first()
            current = PolicyBundle.model_validate_json(row.rules_json)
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
            conn.execute(
                insert(policies_table).values(
                    version=next_version,
                    rules_json=bundle.model_dump_json(),
                    created_at=_utc_now(),
                    created_by=req.created_by,
                )
            )
            return bundle

    def record_heartbeat(self, hb: HeartbeatRequest) -> dict[str, Any]:
        latest = self.get_latest_policy()
        now = _utc_now()
        with self.engine.begin() as conn:
            existing = conn.execute(
                select(agents_table.c.kill_switch).where(
                    agents_table.c.agent_id == hb.agent_id
                )
            ).first()
            if existing is None:
                conn.execute(
                    insert(agents_table).values(
                        agent_id=hb.agent_id,
                        hostname=hb.hostname,
                        os_name=hb.os_name,
                        region_tag=hb.region_tag,
                        agent_version=hb.agent_version,
                        discovered_models_json=json.dumps(hb.discovered_models),
                        discovered_mcp_json=json.dumps(hb.discovered_mcp_servers),
                        detected_env_keys_json=json.dumps(hb.detected_api_key_envs),
                        policy_version=latest.version,
                        kill_switch=0,
                        last_seen_at=now,
                    )
                )
                kill_switch = False
            else:
                conn.execute(
                    update(agents_table)
                    .where(agents_table.c.agent_id == hb.agent_id)
                    .values(
                        hostname=hb.hostname,
                        os_name=hb.os_name,
                        region_tag=hb.region_tag,
                        agent_version=hb.agent_version,
                        discovered_models_json=json.dumps(hb.discovered_models),
                        discovered_mcp_json=json.dumps(hb.discovered_mcp_servers),
                        detected_env_keys_json=json.dumps(hb.detected_api_key_envs),
                        policy_version=latest.version,
                        last_seen_at=now,
                    )
                )
                kill_switch = bool(existing.kill_switch)
        return {"policy_version": latest.version, "kill_switch": kill_switch}

    def list_agents(self) -> list[dict[str, Any]]:
        with self.engine.connect() as conn:
            rows = conn.execute(
                select(agents_table).order_by(desc(agents_table.c.last_seen_at))
            ).mappings().all()
            return [self._hydrate_agent_row(r) for r in rows]

    def set_kill_switch(self, agent_id: str, enabled: bool) -> dict[str, Any] | None:
        with self.engine.begin() as conn:
            res = conn.execute(
                update(agents_table)
                .where(agents_table.c.agent_id == agent_id)
                .values(kill_switch=1 if enabled else 0)
            )
            if res.rowcount == 0:
                return None
            row = conn.execute(
                select(agents_table).where(agents_table.c.agent_id == agent_id)
            ).mappings().first()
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
        locked_agent = (
            agent_id.strip() if isinstance(agent_id, str) and agent_id.strip() else None
        )

        with self.engine.begin() as conn:
            conn.execute(
                insert(enrollment_tokens_table).values(
                    token_id=token_id,
                    token_hash=token_hash,
                    token_prefix=token_prefix,
                    agent_id=locked_agent,
                    created_by=created_by,
                    created_at=created_at,
                    expires_at=expires_at,
                    revoked=0,
                )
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
        with self.engine.connect() as conn:
            rows = conn.execute(
                select(
                    enrollment_tokens_table.c.token_id,
                    enrollment_tokens_table.c.token_prefix,
                    enrollment_tokens_table.c.agent_id,
                    enrollment_tokens_table.c.created_by,
                    enrollment_tokens_table.c.created_at,
                    enrollment_tokens_table.c.expires_at,
                    enrollment_tokens_table.c.used_at,
                    enrollment_tokens_table.c.used_by_agent_id,
                    enrollment_tokens_table.c.revoked,
                )
                .order_by(desc(enrollment_tokens_table.c.created_at))
                .limit(limit)
            ).mappings().all()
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
        with self.engine.begin() as conn:
            res = conn.execute(
                update(enrollment_tokens_table)
                .where(enrollment_tokens_table.c.token_id == token_id)
                .values(revoked=1)
            )
            if res.rowcount == 0:
                return None
            row = conn.execute(
                select(
                    enrollment_tokens_table.c.token_id,
                    enrollment_tokens_table.c.token_prefix,
                    enrollment_tokens_table.c.agent_id,
                    enrollment_tokens_table.c.created_by,
                    enrollment_tokens_table.c.created_at,
                    enrollment_tokens_table.c.expires_at,
                    enrollment_tokens_table.c.used_at,
                    enrollment_tokens_table.c.used_by_agent_id,
                    enrollment_tokens_table.c.revoked,
                ).where(enrollment_tokens_table.c.token_id == token_id)
            ).mappings().first()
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

        with self.engine.begin() as conn:
            row = conn.execute(
                select(enrollment_tokens_table).where(
                    enrollment_tokens_table.c.token_hash == token_hash
                )
            ).mappings().first()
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

            cur = conn.execute(
                update(enrollment_tokens_table)
                .where(
                    enrollment_tokens_table.c.token_id == row["token_id"],
                    enrollment_tokens_table.c.used_at.is_(None),
                    enrollment_tokens_table.c.revoked == 0,
                )
                .values(used_at=now_iso, used_by_agent_id=agent_id)
            )
            if cur.rowcount == 0:
                raise EnrollmentError("Enrollment token has already been used")

            key_id = f"key_{uuid.uuid4().hex[:8]}"
            raw_key = generate_secret_token("sp_agt_")
            key_hash = hash_secret_token(raw_key)
            key_prefix = raw_key[:14]

            conn.execute(
                insert(agent_keys_table).values(
                    key_id=key_id,
                    agent_id=agent_id,
                    key_hash=key_hash,
                    key_prefix=key_prefix,
                    created_at=now_iso,
                    revoked=0,
                )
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
        with self.engine.begin() as conn:
            row = conn.execute(
                select(
                    agent_keys_table.c.key_id,
                    agent_keys_table.c.agent_id,
                    agent_keys_table.c.key_hash,
                    agent_keys_table.c.key_prefix,
                ).where(
                    agent_keys_table.c.key_hash == key_hash,
                    agent_keys_table.c.revoked == 0,
                )
            ).mappings().first()
            if not row or not verify_secret_hash(raw_key, row["key_hash"]):
                return None
            conn.execute(
                update(agent_keys_table)
                .where(agent_keys_table.c.key_id == row["key_id"])
                .values(last_used_at=_utc_now())
            )
            return {
                "key_id": row["key_id"],
                "agent_id": row["agent_id"],
                "key_prefix": row["key_prefix"],
            }

    def list_agent_keys(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.engine.connect() as conn:
            rows = conn.execute(
                select(
                    agent_keys_table.c.key_id,
                    agent_keys_table.c.agent_id,
                    agent_keys_table.c.key_prefix,
                    agent_keys_table.c.created_at,
                    agent_keys_table.c.last_used_at,
                    agent_keys_table.c.revoked,
                    agent_keys_table.c.revoked_at,
                )
                .order_by(desc(agent_keys_table.c.created_at))
                .limit(limit)
            ).mappings().all()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["revoked"] = bool(d["revoked"])
            out.append(d)
        return out

    def revoke_agent_key(self, key_id: str) -> dict[str, Any] | None:
        now = _utc_now()
        with self.engine.begin() as conn:
            res = conn.execute(
                update(agent_keys_table)
                .where(agent_keys_table.c.key_id == key_id)
                .values(revoked=1, revoked_at=now)
            )
            if res.rowcount == 0:
                return None
            row = conn.execute(
                select(
                    agent_keys_table.c.key_id,
                    agent_keys_table.c.agent_id,
                    agent_keys_table.c.key_prefix,
                    agent_keys_table.c.created_at,
                    agent_keys_table.c.last_used_at,
                    agent_keys_table.c.revoked,
                    agent_keys_table.c.revoked_at,
                ).where(agent_keys_table.c.key_id == key_id)
            ).mappings().first()
            d = dict(row)
            d["revoked"] = bool(d["revoked"])
            return d

    # ---------------------------------------------------------
    # Approvals & Tamper-Evident Audit Ledger
    # ---------------------------------------------------------
    def create_approval(self, req: ApprovalCreateRequest) -> dict[str, Any]:
        req_id = f"req_{uuid.uuid4().hex[:8]}"
        now = _utc_now()
        with self.engine.begin() as conn:
            conn.execute(
                insert(approvals_table).values(
                    request_id=req_id,
                    agent_id=req.agent_id,
                    user_goal=req.user_goal,
                    tool_name=req.call.name,
                    args_json=json.dumps(req.call.args),
                    risk_score=req.risk_score,
                    reason=req.reason,
                    status="PENDING",
                    reviewer_note="",
                    created_at=now,
                )
            )
        return {"request_id": req_id, "status": "PENDING", "created_at": now}

    def list_approvals(self, status: str | None = None) -> list[dict[str, Any]]:
        with self.engine.connect() as conn:
            stmt = select(approvals_table).order_by(desc(approvals_table.c.created_at))
            if status:
                stmt = stmt.where(approvals_table.c.status == status)
            else:
                stmt = stmt.limit(100)
            rows = conn.execute(stmt).mappings().all()
            result = []
            for r in rows:
                d = dict(r)
                d["args"] = json.loads(d.pop("args_json"))
                result.append(d)
            return result

    def get_approval(self, request_id: str) -> dict[str, Any] | None:
        with self.engine.connect() as conn:
            row = conn.execute(
                select(approvals_table).where(approvals_table.c.request_id == request_id)
            ).mappings().first()
            return dict(row) if row else None

    def resolve_approval(
        self, request_id: str, approved: bool, reviewer_note: str = ""
    ) -> dict[str, Any] | None:
        status = "APPROVED" if approved else "DENIED"
        now = _utc_now()
        with self.engine.begin() as conn:
            res = conn.execute(
                update(approvals_table)
                .where(
                    approvals_table.c.request_id == request_id,
                    approvals_table.c.status == "PENDING",
                )
                .values(status=status, reviewer_note=reviewer_note, resolved_at=now)
            )
            if res.rowcount == 0:
                return None
            row = conn.execute(
                select(approvals_table).where(approvals_table.c.request_id == request_id)
            ).mappings().first()
            return dict(row)

    def insert_audit_batch(self, entries: list[AuditEntry]) -> int:
        if not entries:
            return 0
        with self.engine.begin() as conn:
            if self.engine.dialect.name == "postgresql":
                conn.execute(
                    text("SELECT pg_advisory_xact_lock(:lock_id)"),
                    {"lock_id": _PG_AUDIT_CHAIN_LOCK_ID},
                )
            last = conn.execute(
                select(audit_logs_table.c.entry_hash)
                .order_by(desc(audit_logs_table.c.id))
                .limit(1)
            ).first()
            prev_hash = last.entry_hash if last else GENESIS_HASH
            rows_to_insert: list[dict[str, Any]] = []
            for e in entries:
                rec = e.model_dump()
                entry_hash = compute_audit_hash(prev_hash, rec)
                rows_to_insert.append(
                    {
                        "agent_id": e.agent_id,
                        "request_id": e.request_id,
                        "tool_name": e.tool_name,
                        "args_json": json.dumps(e.args),
                        "layer": e.layer,
                        "verdict": e.verdict,
                        "risk_score": e.risk_score,
                        "reason": e.reason,
                        "timestamp": e.timestamp,
                        "prev_hash": prev_hash,
                        "entry_hash": entry_hash,
                    }
                )
                prev_hash = entry_hash
            conn.execute(insert(audit_logs_table), rows_to_insert)
        return len(entries)

    def verify_audit_chain(self) -> dict[str, Any]:
        with self.engine.connect() as conn:
            rows = conn.execute(
                select(audit_logs_table).order_by(audit_logs_table.c.id.asc())
            ).mappings().all()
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
        with self.engine.connect() as conn:
            rows = conn.execute(
                select(audit_logs_table)
                .order_by(desc(audit_logs_table.c.id))
                .limit(limit)
            ).mappings().all()
            result = []
            for r in rows:
                d = dict(r)
                d["args"] = json.loads(d.pop("args_json"))
                result.append(d)
            return result
