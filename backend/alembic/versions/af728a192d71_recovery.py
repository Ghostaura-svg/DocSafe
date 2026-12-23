"""Add expiring password recovery challenges."""
from alembic import op
import sqlalchemy as sa

revision = "af728a192d71"
down_revision = "a2c7fb160de1"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("password_recovery",
        sa.Column("key", sa.String(64), primary_key=True),
        sa.Column("digest", sa.String(64), nullable=False),
        *(sa.Column(name, sa.Integer, nullable=False)
          for name in ("expires", "attempts", "sent", "count", "window")))


def downgrade():
    op.drop_table("password_recovery")
