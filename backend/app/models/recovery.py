
from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.database import Base


class RecoveryRequest(Base):
    __tablename__ = "recovery_requests"

    id: Mapped[str] = mapped_column(
        String(64),
        primary_key=True,
    )

    policy_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey(
            "policies.id",
            name="fk_recovery_requests_policy_id",
        ),
        nullable=False,
    )

    reason: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    incident_hash: Mapped[str] = mapped_column(
        String(128),
        nullable=False,
    )

    # The asset the recovery targets (optional for owner-initiated policy-level recoveries).
    asset_id: Mapped[str | None] = mapped_column(String(64), nullable=True)

    # Who initiated the request: always recorded, never inferred later.
    requested_by_user_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    requested_by_trustee_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Filled only from the verified on-chain requester after requestRecovery is mined.
    requester_wallet: Mapped[str | None] = mapped_column(String(42), nullable=True)
    # Client nonce committed into incident_hash together with recovery/asset/policy/version/epoch.
    incident_nonce: Mapped[str | None] = mapped_column(String(128), nullable=True)
    # Verified on-chain cancellation transaction.
    cancel_tx_hash: Mapped[str | None] = mapped_column(String(66), nullable=True)

    # PENDING, APPROVED, CANCELLED, EXPIRED, EXECUTED
    status: Mapped[str] = mapped_column(
        String(32),
        default="PENDING",
        nullable=False,
        index=True,
    )

    approvals: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False,
    )

    required_approvals: Mapped[int] = mapped_column(
        Integer,
        default=3,
        nullable=False,
    )

    policy_version: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )

    policy_epoch: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )

    # Deadline for the entire recovery request.
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime,
        nullable=True,
    )

    # Set only after the policy approval conditions are satisfied.
    execute_after: Mapped[datetime | None] = mapped_column(
        DateTime,
        nullable=True,
    )

    cancelled_at: Mapped[datetime | None] = mapped_column(
        DateTime,
        nullable=True,
    )

    cancellation_reason: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime,
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime,
        default=datetime.utcnow,
        nullable=False,
    )


class RecoveryApproval(Base):
    __tablename__ = "recovery_approvals"

    id: Mapped[str] = mapped_column(
        String(64),
        primary_key=True,
    )

    recovery_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey(
            "recovery_requests.id",
            name="fk_recovery_approvals_recovery_id",
        ),
        nullable=False,
    )

    trustee_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey(
            "trustees.id",
            name="fk_recovery_approvals_trustee_id",
        ),
        nullable=False,
    )

    signature: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime,
        default=datetime.utcnow,
        nullable=False,
    )

    __table_args__ = (
        UniqueConstraint(
            "recovery_id",
            "trustee_id",
            name="uq_recovery_trustee_approval",
        ),
    )


class ShareReleaseChallenge(Base):
    __tablename__ = "share_release_challenges"

    id: Mapped[str] = mapped_column(
        String(64),
        primary_key=True,
    )

    recovery_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("recovery_requests.id"),
        nullable=False,
    )

    asset_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("protected_assets.id"),
        nullable=False,
    )

    trustee_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("trustees.id"),
        nullable=False,
    )

    nonce_hash: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )

    policy_version: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )

    policy_epoch: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )

    expires_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
    )

    consumed_at: Mapped[datetime | None] = mapped_column(
        DateTime,
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime,
        default=datetime.utcnow,
        nullable=False,
    )
