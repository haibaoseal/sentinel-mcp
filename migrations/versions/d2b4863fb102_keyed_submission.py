"""Durable admission for retried task creation. Legacy rows stay unkeyed."""

import sqlalchemy as sa
from alembic import op

revision = "d2b4863fb102"
down_revision = "c3f8a1e2d901"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("agent_tasks", sa.Column("submission_scope", sa.String(64), nullable=True))
    op.add_column("agent_tasks", sa.Column("submission_payload", sa.String(64), nullable=True))
    op.create_index(
        "ix_agent_tasks_submission_scope", "agent_tasks", ["submission_scope"], unique=True
    )


def downgrade() -> None:
    op.drop_index("ix_agent_tasks_submission_scope", table_name="agent_tasks")
    with op.batch_alter_table("agent_tasks") as batch:
        batch.drop_column("submission_payload")
        batch.drop_column("submission_scope")
