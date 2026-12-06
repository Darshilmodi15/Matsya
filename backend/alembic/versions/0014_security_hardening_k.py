"""Part K security hardening columns for failed logins, users, and device sessions.

Revision ID: 0014_security_hardening_k
Revises: 0013_failed_login_logs
Create Date: 2026-12-07
"""
from alembic import op
import sqlalchemy as sa

revision = "0014_security_hardening_k"
down_revision = "0013_failed_login_logs"
branch_labels = None
depends_on = None


def _table_exists(name: str) -> bool:
    return sa.inspect(op.get_bind()).has_table(name)


def _column_exists(table: str, column: str) -> bool:
    if not _table_exists(table):
        return False
    return any(col["name"] == column for col in sa.inspect(op.get_bind()).get_columns(table))


def _index_exists(table: str, index_name: str) -> bool:
    if not _table_exists(table):
        return False
    return any(idx["name"] == index_name for idx in sa.inspect(op.get_bind()).get_indexes(table))


def upgrade() -> None:
    # K3: Rate-limited log aggregation columns on failed_login_events
    if _table_exists("failed_login_events"):
        if not _column_exists("failed_login_events", "attempt_count"):
            op.add_column(
                "failed_login_events",
                sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="1"),
            )
        if not _column_exists("failed_login_events", "bucket_minute"):
            op.add_column(
                "failed_login_events",
                sa.Column("bucket_minute", sa.String(length=16), nullable=True),
            )
        if not _column_exists("failed_login_events", "updated_at"):
            op.add_column(
                "failed_login_events",
                sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
            )
        if not _index_exists("failed_login_events", "ix_failed_login_events_bucket_minute"):
            op.create_index(
                "ix_failed_login_events_bucket_minute",
                "failed_login_events",
                ["bucket_minute"],
            )
        if not _index_exists("failed_login_events", "ix_failed_login_rate_bucket"):
            op.create_index(
                "ix_failed_login_rate_bucket",
                "failed_login_events",
                ["reason_code", "endpoint", "ip_address", "bucket_minute"],
            )

    # K4 & K7: Signup suspicion flags and admin suspension metadata on users
    if _table_exists("users"):
        if not _column_exists("users", "suspicion_flags_json"):
            op.add_column("users", sa.Column("suspicion_flags_json", sa.Text(), nullable=True))
        if not _column_exists("users", "signup_ip_hash"):
            op.add_column("users", sa.Column("signup_ip_hash", sa.String(length=64), nullable=True))
        if not _column_exists("users", "signup_country"):
            op.add_column("users", sa.Column("signup_country", sa.String(length=8), nullable=True))
        if not _column_exists("users", "suspended_at"):
            op.add_column("users", sa.Column("suspended_at", sa.DateTime(timezone=True), nullable=True))
        if not _column_exists("users", "suspended_reason"):
            op.add_column("users", sa.Column("suspended_reason", sa.String(length=255), nullable=True))
        if not _index_exists("users", "ix_users_signup_ip_hash"):
            op.create_index("ix_users_signup_ip_hash", "users", ["signup_ip_hash"])

    # K5: Refresh token rotation metadata on device_sessions
    if _table_exists("device_sessions"):
        if not _column_exists("device_sessions", "refresh_token_hash"):
            op.add_column(
                "device_sessions",
                sa.Column("refresh_token_hash", sa.String(length=64), nullable=True),
            )
        if not _column_exists("device_sessions", "refresh_rotated_at"):
            op.add_column(
                "device_sessions",
                sa.Column("refresh_rotated_at", sa.DateTime(timezone=True), nullable=True),
            )
        if not _column_exists("device_sessions", "refresh_expires_at"):
            op.add_column(
                "device_sessions",
                sa.Column("refresh_expires_at", sa.DateTime(timezone=True), nullable=True),
            )
        if not _index_exists("device_sessions", "ix_device_sessions_refresh_token_hash"):
            op.create_index(
                "ix_device_sessions_refresh_token_hash",
                "device_sessions",
                ["refresh_token_hash"],
                unique=True,
            )


def downgrade() -> None:
    if _table_exists("device_sessions"):
        if _index_exists("device_sessions", "ix_device_sessions_refresh_token_hash"):
            op.drop_index("ix_device_sessions_refresh_token_hash", table_name="device_sessions")
        with op.batch_alter_table("device_sessions") as batch_op:
            for col in ("refresh_expires_at", "refresh_rotated_at", "refresh_token_hash"):
                if _column_exists("device_sessions", col):
                    batch_op.drop_column(col)

    if _table_exists("users"):
        if _index_exists("users", "ix_users_signup_ip_hash"):
            op.drop_index("ix_users_signup_ip_hash", table_name="users")
        with op.batch_alter_table("users") as batch_op:
            for col in (
                "suspended_reason",
                "suspended_at",
                "signup_country",
                "signup_ip_hash",
                "suspicion_flags_json",
            ):
                if _column_exists("users", col):
                    batch_op.drop_column(col)

    if _table_exists("failed_login_events"):
        if _index_exists("failed_login_events", "ix_failed_login_rate_bucket"):
            op.drop_index("ix_failed_login_rate_bucket", table_name="failed_login_events")
        if _index_exists("failed_login_events", "ix_failed_login_events_bucket_minute"):
            op.drop_index("ix_failed_login_events_bucket_minute", table_name="failed_login_events")
        with op.batch_alter_table("failed_login_events") as batch_op:
            for col in ("updated_at", "bucket_minute", "attempt_count"):
                if _column_exists("failed_login_events", col):
                    batch_op.drop_column(col)
