"""recovery initiator, asset binding and verified cancellation evidence

Revision ID: b2c3d4e5f6a7
Revises: a1b2c3d4e5f6
Create Date: 2026-12-08
"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = "b2c3d4e5f6a7"
down_revision: Union[str, Sequence[str], None] = "a1b2c3d4e5f6"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # All columns are nullable: existing rows and V1 flows keep working unchanged.
    op.add_column("recovery_requests", sa.Column("asset_id", sa.String(length=64), nullable=True))
    op.add_column("recovery_requests", sa.Column("requested_by_user_id", sa.String(length=64), nullable=True))
    op.add_column("recovery_requests", sa.Column("requested_by_trustee_id", sa.String(length=64), nullable=True))
    op.add_column("recovery_requests", sa.Column("requester_wallet", sa.String(length=42), nullable=True))
    op.add_column("recovery_requests", sa.Column("cancel_tx_hash", sa.String(length=66), nullable=True))


def downgrade() -> None:
    for column in ("cancel_tx_hash", "requester_wallet", "requested_by_trustee_id", "requested_by_user_id", "asset_id"):
        op.drop_column("recovery_requests", column)
