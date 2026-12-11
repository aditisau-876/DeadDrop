
from __future__ import annotations

from pydantic import BaseModel, Field


class RecoveryCreate(BaseModel):
    policy_id: str = Field(min_length=1, max_length=64)

    reason: str = Field(
        min_length=1,
        max_length=1000,
    )

    incident_hash: str = Field(
        min_length=1,
        max_length=128,
    )

    # Required when a trustee initiates recovery (eligibility is checked per asset).
    asset_id: str | None = Field(default=None, min_length=1, max_length=64)


class RecoveryApproval(BaseModel):
    recovery_id: str = Field(min_length=1, max_length=64)

    trustee_id: str = Field(min_length=1, max_length=64)

    signature: str = Field(
        min_length=1,
        max_length=1024,
    )


class RecoveryCancel(BaseModel):
    reason: str = Field(
        min_length=1,
        max_length=500,
    )

    # Mined cancelRecovery transaction. Required whenever the recovery exists on-chain:
    # a database-only cancellation is never accepted for an on-chain recovery.
    transaction_hash: str | None = Field(
        default=None, pattern=r"^0x[0-9a-fA-F]{64}$"
    )


class RecoveryResponse(BaseModel):
    id: str
    policy_id: str
    reason: str
    incident_hash: str

    status: str

    approvals: int
    required_approvals: int

    policy_version: int
    policy_epoch: int

    expires_at: str | None = None
    execute_after: str | None = None

    cancelled_at: str | None = None
    cancellation_reason: str | None = None

    completed_at: str | None = None

    asset_id: str | None = None
    requested_by_trustee_id: str | None = None
    requester_wallet: str | None = None
    cancel_tx_hash: str | None = None

    can_release: bool = False
