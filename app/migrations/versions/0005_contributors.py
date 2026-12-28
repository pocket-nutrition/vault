"""Contributor tokens and the account role that goes with them."""

import sqlalchemy as sa
from alembic import op

revision = "0005"
down_revision = "0004"


def upgrade() -> None:
    with op.batch_alter_table("accounts") as batch:
        batch.add_column(sa.Column("contributor_role", sa.String(16), nullable=False, server_default="contributor"))
    op.create_table(
        "contributor_tokens",
        sa.Column("token_hash", sa.String(64), primary_key=True),
        sa.Column("account_id", sa.String(36), sa.ForeignKey("accounts.id"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_contributor_tokens_account_id", "contributor_tokens", ["account_id"])


def downgrade() -> None:
    raise NotImplementedError("Forward-only: restore from backup instead")
