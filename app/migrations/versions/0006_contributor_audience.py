"""The server a contributor token is made for."""

import sqlalchemy as sa
from alembic import op

revision = "0006"
down_revision = "0005"


def upgrade() -> None:
    # Tokens already given out name no server: they are refused by the API and end within the hour.
    with op.batch_alter_table("contributor_tokens") as batch:
        batch.add_column(sa.Column("audience", sa.String(255), nullable=True))


def downgrade() -> None:
    raise NotImplementedError("Forward-only: restore from backup instead")
