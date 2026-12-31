"""Initial ShearPin Control Plane v3 schema

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-28 00:00:00.000000
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import context, op

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "agents",
        sa.Column("agent_id", sa.Text(), nullable=False),
        sa.Column("hostname", sa.Text(), nullable=False),
        sa.Column("os_name", sa.Text(), nullable=False),
        sa.Column("region_tag", sa.Text(), nullable=False),
        sa.Column("agent_version", sa.Text(), nullable=False),
        sa.Column("discovered_models_json", sa.Text(), nullable=False),
        sa.Column("discovered_mcp_json", sa.Text(), server_default="[]", nullable=False),
        sa.Column("detected_env_keys_json", sa.Text(), server_default="[]", nullable=False),
        sa.Column("policy_version", sa.Integer(), server_default="1", nullable=False),
        sa.Column("kill_switch", sa.Integer(), server_default="0", nullable=False),
        sa.Column("last_seen_at", sa.Text(), nullable=False),
        sa.PrimaryKeyConstraint("agent_id"),
        if_not_exists=True,
    )

    # Upgrade pre-existing v0.4.0 SQLite DBs that created `agents` without v3 Shadow AI columns
    if not context.is_offline_mode():
        inspector = sa.inspect(op.get_bind())
        agent_cols = {c["name"] for c in inspector.get_columns("agents")}
        if "discovered_mcp_json" not in agent_cols:
            op.add_column(
                "agents",
                sa.Column("discovered_mcp_json", sa.Text(), server_default="[]", nullable=False),
            )
        if "detected_env_keys_json" not in agent_cols:
            op.add_column(
                "agents",
                sa.Column("detected_env_keys_json", sa.Text(), server_default="[]", nullable=False),
            )

    op.create_table(
        "policies",
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("rules_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.Text(), nullable=False),
        sa.Column("created_by", sa.Text(), nullable=False),
        sa.PrimaryKeyConstraint("version"),
        if_not_exists=True,
    )

    op.create_table(
        "approvals",
        sa.Column("request_id", sa.Text(), nullable=False),
        sa.Column("agent_id", sa.Text(), nullable=False),
        sa.Column("user_goal", sa.Text(), nullable=False),
        sa.Column("tool_name", sa.Text(), nullable=False),
        sa.Column("args_json", sa.Text(), nullable=False),
        sa.Column("risk_score", sa.Integer(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("reviewer_note", sa.Text(), server_default="", nullable=False),
        sa.Column("created_at", sa.Text(), nullable=False),
        sa.Column("resolved_at", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("request_id"),
        if_not_exists=True,
    )
    op.create_index("ix_approvals_status", "approvals", ["status"], if_not_exists=True)
    op.create_index("ix_approvals_agent_id", "approvals", ["agent_id"], if_not_exists=True)

    op.create_table(
        "audit_logs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("agent_id", sa.Text(), nullable=False),
        sa.Column("request_id", sa.Text(), nullable=True),
        sa.Column("tool_name", sa.Text(), nullable=False),
        sa.Column("args_json", sa.Text(), nullable=False),
        sa.Column("layer", sa.Text(), nullable=False),
        sa.Column("verdict", sa.Text(), nullable=False),
        sa.Column("risk_score", sa.Integer(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("timestamp", sa.Text(), nullable=False),
        sa.Column("prev_hash", sa.Text(), nullable=False),
        sa.Column("entry_hash", sa.Text(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        if_not_exists=True,
    )
    op.create_index("ix_audit_logs_agent_id", "audit_logs", ["agent_id"], if_not_exists=True)

    op.create_table(
        "enrollment_tokens",
        sa.Column("token_id", sa.Text(), nullable=False),
        sa.Column("token_hash", sa.Text(), nullable=False),
        sa.Column("token_prefix", sa.Text(), nullable=False),
        sa.Column("agent_id", sa.Text(), nullable=True),
        sa.Column("created_by", sa.Text(), nullable=False),
        sa.Column("created_at", sa.Text(), nullable=False),
        sa.Column("expires_at", sa.Text(), nullable=False),
        sa.Column("used_at", sa.Text(), nullable=True),
        sa.Column("used_by_agent_id", sa.Text(), nullable=True),
        sa.Column("revoked", sa.Integer(), server_default="0", nullable=False),
        sa.PrimaryKeyConstraint("token_id"),
        sa.UniqueConstraint("token_hash"),
        if_not_exists=True,
    )

    op.create_table(
        "agent_keys",
        sa.Column("key_id", sa.Text(), nullable=False),
        sa.Column("agent_id", sa.Text(), nullable=False),
        sa.Column("key_hash", sa.Text(), nullable=False),
        sa.Column("key_prefix", sa.Text(), nullable=False),
        sa.Column("created_at", sa.Text(), nullable=False),
        sa.Column("last_used_at", sa.Text(), nullable=True),
        sa.Column("revoked", sa.Integer(), server_default="0", nullable=False),
        sa.Column("revoked_at", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("key_id"),
        sa.UniqueConstraint("key_hash"),
        if_not_exists=True,
    )
    op.create_index("ix_agent_keys_agent_id", "agent_keys", ["agent_id"], if_not_exists=True)


def downgrade() -> None:
    op.drop_index("ix_agent_keys_agent_id", table_name="agent_keys", if_exists=True)
    op.drop_table("agent_keys", if_exists=True)
    op.drop_table("enrollment_tokens", if_exists=True)
    op.drop_index("ix_audit_logs_agent_id", table_name="audit_logs", if_exists=True)
    op.drop_table("audit_logs", if_exists=True)
    op.drop_index("ix_approvals_agent_id", table_name="approvals", if_exists=True)
    op.drop_index("ix_approvals_status", table_name="approvals", if_exists=True)
    op.drop_table("approvals", if_exists=True)
    op.drop_table("policies", if_exists=True)
    op.drop_table("agents", if_exists=True)
