from __future__ import annotations

from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, update

from server.db import ControlPlaneDB, EnrollmentError, create_control_plane_db
from server.storage_sqlalchemy import (
    SQLAlchemyControlPlaneDB,
    audit_logs_table,
    normalize_database_url,
)
from shared.models import (
    AgentEnrollRequest,
    ApprovalCreateRequest,
    AuditEntry,
    HeartbeatRequest,
    PolicyUpdateRequest,
    ToolCall,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _alembic_config(db_url: str) -> Config:
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO_ROOT / "alembic"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    return cfg


def test_normalize_database_url_and_factory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert (
        normalize_database_url("postgres://u:p@db:5432/shearpin")
        == "postgresql+psycopg://u:p@db:5432/shearpin"
    )
    assert (
        normalize_database_url("postgresql://u:p@db:5432/shearpin")
        == "postgresql+psycopg://u:p@db:5432/shearpin"
    )
    assert (
        normalize_database_url("postgresql+psycopg://u:p@db:5432/shearpin")
        == "postgresql+psycopg://u:p@db:5432/shearpin"
    )

    monkeypatch.delenv("CP_DATABASE_URL", raising=False)
    sqlite_db = create_control_plane_db(db_path=str(tmp_path / "plain.db"))
    assert isinstance(sqlite_db, ControlPlaneDB)

    sa_db = create_control_plane_db(
        database_url=f"sqlite:///{(tmp_path / 'sa.db').as_posix()}"
    )
    assert isinstance(sa_db, SQLAlchemyControlPlaneDB)


def test_alembic_upgrade_downgrade_roundtrip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "alembic_test.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    monkeypatch.setenv("CP_DATABASE_URL", db_url)

    cfg = _alembic_config(db_url)
    command.upgrade(cfg, "head")

    store = SQLAlchemyControlPlaneDB(db_url, auto_create=False)
    inspector = inspect(store.engine)
    tables = set(inspector.get_table_names())
    assert {
        "agents",
        "policies",
        "approvals",
        "audit_logs",
        "enrollment_tokens",
        "agent_keys",
        "alembic_version",
    }.issubset(tables)

    # Downgrade cleanly removes all application tables
    command.downgrade(cfg, "base")
    inspector = inspect(store.engine)
    remaining = set(inspector.get_table_names())
    assert "agents" not in remaining
    assert "audit_logs" not in remaining

    # Re-upgrade cleanly recreates schema
    command.upgrade(cfg, "head")
    inspector = inspect(store.engine)
    assert "agent_keys" in set(inspector.get_table_names())


def test_alembic_upgrade_head_on_preexisting_sqlite_db(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "existing_cp.db"
    # Simulate a pre-existing ControlPlaneDB created directly without Alembic
    ControlPlaneDB(str(db_file))
    db_url = f"sqlite:///{db_file.as_posix()}"
    monkeypatch.setenv("CP_DATABASE_URL", db_url)

    cfg = _alembic_config(db_url)
    command.upgrade(cfg, "head")

    store = SQLAlchemyControlPlaneDB(db_url, auto_create=False)
    assert "alembic_version" in set(inspect(store.engine).get_table_names())
    assert store.get_latest_policy().version == 1


def test_sqlalchemy_backend_full_parity_and_tamper_detection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "parity.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    monkeypatch.setenv("CP_DATABASE_URL", db_url)
    command.upgrade(_alembic_config(db_url), "head")

    db = SQLAlchemyControlPlaneDB(db_url, auto_create=False)

    # 1. Policies
    assert db.get_latest_policy().version == 1
    v2 = db.publish_new_policy(
        PolicyUpdateRequest(blocked_tools=["wipe_disk"], human_risk_threshold=60)
    )
    assert v2.version == 2
    assert db.get_latest_policy().blocked_tools == ["wipe_disk"]
    assert len(db.list_policy_history()) == 2

    # 2. Enrollment tokens & per-agent keys
    tok = db.create_enrollment_token(agent_id="pg-agent-1", expires_in_hours=6)
    issued = db.redeem_enrollment_token(
        AgentEnrollRequest(enrollment_token=tok["token"], agent_id="pg-agent-1")
    )
    assert issued["api_key"].startswith("sp_agt_")
    with pytest.raises(EnrollmentError):
        db.redeem_enrollment_token(
            AgentEnrollRequest(enrollment_token=tok["token"], agent_id="pg-agent-1")
        )
    auth = db.authenticate_agent_key(issued["api_key"])
    assert auth is not None and auth["agent_id"] == "pg-agent-1"

    # 3. Heartbeat & Kill-Switch
    hb = db.record_heartbeat(
        HeartbeatRequest(
            agent_id="pg-agent-1",
            hostname="pg-host",
            os_name="Linux",
            discovered_models=["vllm:qwen2.5"],
            discovered_mcp_servers=["mcp:cursor:github"],
            detected_api_key_envs=["OPENAI_API_KEY"],
        )
    )
    assert hb == {"policy_version": 2, "kill_switch": False}
    ks = db.set_kill_switch("pg-agent-1", enabled=True)
    assert ks is not None and ks["kill_switch"] is True
    assert db.list_agents()[0]["discovered_mcp_servers"] == ["mcp:cursor:github"]

    # 4. Approvals
    created = db.create_approval(
        ApprovalCreateRequest(
            agent_id="pg-agent-1",
            user_goal="Deploy",
            call=ToolCall(name="deploy_prod", args={"env": "prod"}),
            risk_score=90,
            reason="High risk",
        )
    )
    resolved = db.resolve_approval(
        created["request_id"], approved=True, reviewer_note="LGTM"
    )
    assert resolved is not None and resolved["status"] == "APPROVED"

    # 5. Hash-chained audit ledger & tamper detection
    entries = [
        AuditEntry(
            agent_id="pg-agent-1",
            tool_name="read_file",
            args={"path": "/workspace/a.txt"},
            layer="deterministic",
            verdict="ALLOW",
            risk_score=0,
            reason="Safe read",
            timestamp="2026-12-28T00:00:01+00:00",
        ),
        AuditEntry(
            agent_id="pg-agent-1",
            tool_name="deploy_prod",
            args={"env": "prod"},
            layer="human",
            verdict="ALLOW",
            risk_score=90,
            reason="LGTM",
            timestamp="2026-12-28T00:00:02+00:00",
        ),
    ]
    assert db.insert_audit_batch(entries) == 2
    assert db.verify_audit_chain()["valid"] is True

    # Tamper with row 1 directly in SQL and verify chain detection catches it
    with db.engine.begin() as conn:
        conn.execute(
            update(audit_logs_table)
            .where(audit_logs_table.c.id == 1)
            .values(verdict="BLOCK")
        )
    check = db.verify_audit_chain()
    assert check["valid"] is False
    assert check["broken_at_id"] == 1

    # 6. Revoke key
    rev = db.revoke_agent_key(issued["key_id"])
    assert rev is not None and rev["revoked"] is True
    assert db.authenticate_agent_key(issued["api_key"]) is None
