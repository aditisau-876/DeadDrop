"""store the incident nonce that commits a recovery to its asset

Revision ID: c3d4e5f6a7b8
Revises: b2c3d4e5f6a7
Create Date: 2026-12-09
"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = "c3d4e5f6a7b8"
down_revision: Union[str, Sequence[str], None] = "b2c3d4e5f6a7"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Nullable: legacy recoveries (policy-level, random incident hash) keep working unchanged.
    op.add_column("recovery_requests", sa.Column("incident_nonce", sa.String(length=128), nullable=True))


def downgrade() -> None:
    op.drop_column("recovery_requests", "incident_nonce")
