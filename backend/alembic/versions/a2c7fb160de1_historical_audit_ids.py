"""Keep historical user identifiers immutable when an account is removed."""
from alembic import op

revision = "a2c7fb160de1"
down_revision = "58de9a21ab04"
branch_labels = None
depends_on = None


def upgrade():
    # SET NULL would rewrite protected history and break the audit chain.
    op.drop_constraint("audit_logs_user_id_fkey", "audit_logs", type_="foreignkey")


def downgrade():
    # Existing historical identifiers can refer to already-deleted accounts.
    op.create_foreign_key(
        "audit_logs_user_id_fkey", "audit_logs", "users", ["user_id"], ["id"],
        ondelete="SET NULL", postgresql_not_valid=True,
    )
