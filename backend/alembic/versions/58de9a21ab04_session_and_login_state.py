"""Persist account lockouts and active login sessions."""
from alembic import op
import sqlalchemy as sa

revision = "58de9a21ab04"
down_revision = "21f827deaef4"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "login_attempts",
        sa.Column("account", sa.String(64), primary_key=True),
        sa.Column("failures", sa.Integer, nullable=False),
        sa.Column("locked_until", sa.Float, nullable=False),
    )
    op.create_table(
        "active_sessions",
        sa.Column("jti", sa.String(64), primary_key=True),
        sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("last_active", sa.Float, nullable=False),
    )
    op.create_index("ix_active_sessions_user_id", "active_sessions", ["user_id"])
    op.create_index("ix_active_sessions_last_active", "active_sessions", ["last_active"])


def downgrade():
    op.drop_table("active_sessions")
    op.drop_table("login_attempts")
