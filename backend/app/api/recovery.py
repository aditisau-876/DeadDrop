
from __future__ import annotations

from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.security import (
    generate_identifier,
    get_current_user,
    require_roles,
    ensure_owner_or_admin,
)
from app.db.database import get_db

from app.models.policy import Policy
from app.models.recovery import (
    RecoveryApproval as RecoveryApprovalModel,
    RecoveryRequest,
)
from app.models.asset import ProtectedAsset
from app.models.share import EncryptedShare
from app.models.trustee import Trustee
from app.api.blockchain import blockchain, verify_onchain_cancellation
from app.services.audit_log import record_domain_event
from app.services.recovery_binding import compute_incident

from app.schemas.recovery import (
    RecoveryCreate,
    RecoveryApproval as RecoveryApprovalInput,
    RecoveryCancel,
    RecoveryResponse,
)

from app.services.access_structure import (
    evaluate,
    minimum_approvals,
)

from app.services.recovery_lifecycle import (
    expire_recovery_if_needed,
    recovery_release_block_reason,
)

from app.crypto.signatures import verify_approval_signature


MAX_ACTIVE_RECOVERIES_PER_POLICY = 5
MAX_TRUSTEE_RECOVERIES_PER_DAY = 3

router = APIRouter(
    prefix="/api/recovery",
    tags=["Recovery"],
)


def serialize_recovery(
    recovery: RecoveryRequest,
) -> dict:
    now = datetime.utcnow()

    can_release = (
        recovery.status == "APPROVED"
        and recovery.execute_after is not None
        and recovery.execute_after <= now
        and (
            recovery.expires_at is None
            or recovery.expires_at > now
        )
    )

    return {
        "id": recovery.id,
        "policy_id": recovery.policy_id,
        "reason": recovery.reason,
        "incident_hash": recovery.incident_hash,
        "status": recovery.status,
        "approvals": recovery.approvals,
        "required_approvals": recovery.required_approvals,
        "policy_version": recovery.policy_version,
        "policy_epoch": recovery.policy_epoch,
        "expires_at": (
            recovery.expires_at.isoformat()
            if recovery.expires_at
            else None
        ),
        "execute_after": (
            recovery.execute_after.isoformat()
            if recovery.execute_after
            else None
        ),
        "cancelled_at": (
            recovery.cancelled_at.isoformat()
            if recovery.cancelled_at
            else None
        ),
        "cancellation_reason": recovery.cancellation_reason,
        "completed_at": (
            recovery.completed_at.isoformat()
            if recovery.completed_at
            else None
        ),
        "asset_id": recovery.asset_id,
        "requested_by_trustee_id": recovery.requested_by_trustee_id,
        "requester_wallet": recovery.requester_wallet,
        "cancel_tx_hash": recovery.cancel_tx_hash,
        "can_release": can_release,
    }


def can_view_recovery(
    user,
    policy: Policy,
    db: Session,
) -> bool:
    if user.role == "admin":
        return True

    if user.role == "owner":
        return policy.owner_user_id == user.id

    if user.role == "trustee":
        trustee = db.scalar(
            select(Trustee).where(
                Trustee.user_id == user.id
            )
        )

        if trustee is None or not trustee.active:
            return False

        return trustee.id in set(policy.trustee_ids or [])

    return False


def refresh_expiry(
    recovery: RecoveryRequest,
    db: Session,
) -> None:
    changed = expire_recovery_if_needed(recovery)

    if changed:
        db.commit()
        db.refresh(recovery)



def _active_recovery_ids(db: Session, policy_id: str) -> list[str]:
    return list(
        db.scalars(
            select(RecoveryRequest.id).where(
                RecoveryRequest.policy_id == policy_id,
                RecoveryRequest.status.in_(("PENDING", "APPROVED")),
            )
        ).all()
    )


def _trustee_requests_last_24h(db: Session, trustee_id: str) -> int:
    return len(
        db.scalars(
            select(RecoveryRequest.id).where(
                RecoveryRequest.requested_by_trustee_id == trustee_id,
                RecoveryRequest.created_at >= datetime.utcnow() - timedelta(hours=24),
            )
        ).all()
    )


def trustee_blockers(db: Session, trustee: Trustee, policy: Policy, asset: ProtectedAsset) -> list[tuple[int, str]]:
    """Every reason this trustee may NOT initiate recovery for this asset (empty list = eligible).

    Single source of truth for both the create endpoint and the eligibility listing the UI shows.
    """
    blockers: list[tuple[int, str]] = []
    if not trustee.active or trustee.id not in set(policy.trustee_ids or []):
        blockers.append((403, "You are not an active trustee of this policy."))
    if not policy.active:
        blockers.append((409, "This policy is inactive."))
    if not trustee.wallet_address:
        blockers.append((409, "Register your trustee wallet before requesting recovery."))
    if asset.policy_id != policy.id:
        blockers.append((404, "Asset not found for this policy."))
    elif int(asset.epoch) != int(policy.epoch):
        blockers.append((409, "The asset is not on the policy's current epoch."))
    holds_share = db.scalar(
        select(EncryptedShare.id).where(
            EncryptedShare.asset_id == asset.id,
            EncryptedShare.trustee_id == trustee.id,
            EncryptedShare.epoch == asset.epoch,
        )
    )
    if holds_share is None:
        blockers.append((403, "You hold no current-epoch share of this asset."))
    if len(_active_recovery_ids(db, policy.id)) >= MAX_ACTIVE_RECOVERIES_PER_POLICY:
        blockers.append((429, "Too many active recovery requests for this policy."))
    if _trustee_requests_last_24h(db, trustee.id) >= MAX_TRUSTEE_RECOVERIES_PER_DAY:
        blockers.append((429, "Trustee recovery request limit reached; try again later."))
    return blockers


@router.get("/trustee/eligible-assets")
def list_trustee_eligible_assets(
    db: Session = Depends(get_db),
    user=Depends(require_roles("trustee")),
):
    """Assets of policies the signed-in trustee belongs to, with live eligibility and the reasons."""
    trustee = db.scalar(select(Trustee).where(Trustee.user_id == user.id))
    if trustee is None:
        raise HTTPException(status_code=404, detail="No trustee record is linked to your account.")
    policies = [
        p for p in db.scalars(select(Policy)).all() if trustee.id in set(p.trustee_ids or [])
    ]
    items = []
    for policy in policies:
        for asset in db.scalars(select(ProtectedAsset).where(ProtectedAsset.policy_id == policy.id)).all():
            blockers = trustee_blockers(db, trustee, policy, asset)
            has_share = not any("current-epoch share" in message for _, message in blockers)
            items.append(
                {
                    "asset_id": asset.id,
                    "asset_name": asset.name,
                    "policy_id": policy.id,
                    "policy_name": policy.name,
                    "epoch": int(asset.epoch),
                    "has_current_share": has_share,
                    "eligible": not blockers,
                    "reasons": [message for _, message in blockers],
                    "active_recoveries": len(_active_recovery_ids(db, policy.id)),
                }
            )
    return {
        "trustee": {
            "id": trustee.id,
            "name": trustee.name,
            "wallet_address": trustee.wallet_address,
            "wallet_registered": bool(trustee.wallet_address),
        },
        "limits": {
            "max_requests_per_24h": MAX_TRUSTEE_RECOVERIES_PER_DAY,
            "requests_last_24h": _trustee_requests_last_24h(db, trustee.id),
            "max_active_per_policy": MAX_ACTIVE_RECOVERIES_PER_POLICY,
        },
        "assets": items,
    }


@router.post(
    "",
    response_model=RecoveryResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_recovery(
    data: RecoveryCreate,
    db: Session = Depends(get_db),
    user=Depends(require_roles("owner", "admin", "trustee")),
):
    policy = db.scalar(select(Policy).where(Policy.id == data.policy_id).with_for_update())

    if policy is None:
        raise HTTPException(
            status_code=404,
            detail="Policy not found.",
        )

    initiating_trustee = None
    asset = None
    if data.asset_id:
        asset = db.get(ProtectedAsset, data.asset_id)
        if asset is None or asset.policy_id != policy.id:
            raise HTTPException(status_code=404, detail="Asset not found for this policy.")

    if user.role == "trustee":
        # Trustee-initiated recovery: allowed only for an eligible member (see trustee_blockers).
        initiating_trustee = db.scalar(select(Trustee).where(Trustee.user_id == user.id))
        if initiating_trustee is None:
            raise HTTPException(status_code=403, detail="You are not an active trustee of this policy.")
        if asset is None:
            raise HTTPException(status_code=422, detail="Trustee-initiated recovery must name the asset.")
        blockers = trustee_blockers(db, initiating_trustee, policy, asset)
        if blockers:
            code, message = blockers[0]
            raise HTTPException(status_code=code, detail=message)
    else:
        ensure_owner_or_admin(
            user,
            policy.owner_user_id,
        )
        if len(_active_recovery_ids(db, policy.id)) >= MAX_ACTIVE_RECOVERIES_PER_POLICY:
            raise HTTPException(status_code=429, detail="Too many active recovery requests for this policy.")

    if not policy.active:
        raise HTTPException(
            status_code=409,
            detail="This policy is inactive.",
        )

    if (
        policy.expiry_seconds is not None
        and policy.expiry_seconds <= (policy.timelock_seconds or 0)
    ):
        raise HTTPException(
            status_code=422,
            detail="Policy expiry must be longer than its recovery timelock.",
        )

    if not policy.policy_tree:
        raise HTTPException(
            status_code=409,
            detail=(
                "This policy does not have "
                "a structured access policy."
            ),
        )

    try:
        required = minimum_approvals(
            policy.policy_tree
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid policy tree: {exc}",
        ) from exc

    now = datetime.utcnow()

    expires_at = None

    if policy.expiry_seconds is not None:
        expires_at = now + timedelta(
            seconds=policy.expiry_seconds
        )

    new_recovery_id = generate_identifier()
    # The client supplies only a nonce; the incident that goes on-chain and that trustees sign is
    # a commitment to this recovery, its asset, the policy and its version/epoch.
    incident = compute_incident(
        recovery_id=new_recovery_id,
        asset_id=data.asset_id,
        policy_id=policy.id,
        policy_version=policy.version,
        policy_epoch=policy.epoch,
        nonce=data.incident_hash,
    )

    recovery = RecoveryRequest(
        id=new_recovery_id,
        policy_id=policy.id,
        reason=data.reason,
        incident_hash=incident,
        incident_nonce=data.incident_hash,
        status="PENDING",
        approvals=0,
        required_approvals=required,
        policy_version=policy.version,
        policy_epoch=policy.epoch,
        expires_at=expires_at,
        execute_after=None,
        created_at=now,
        asset_id=data.asset_id,
        requested_by_user_id=user.id,
        requested_by_trustee_id=initiating_trustee.id if initiating_trustee else None,
    )

    db.add(recovery)
    db.commit()
    db.refresh(recovery)

    record_domain_event(
        db,
        actor_user_id=user.id,
        action="RECOVERY_BY_TRUSTEE" if initiating_trustee else "RECOVERY_BY_OWNER",
        route=f"/api/recovery/{recovery.id}",
        status_code=201,
    )

    return serialize_recovery(recovery)


@router.get(
    "",
    response_model=list[RecoveryResponse],
)
def list_recoveries(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    recoveries = db.scalars(
        select(RecoveryRequest).order_by(
            RecoveryRequest.created_at.desc()
        )
    ).all()

    visible = []

    for recovery in recoveries:
        policy = db.get(
            Policy,
            recovery.policy_id,
        )

        if policy is None:
            continue

        if not can_view_recovery(
            user,
            policy,
            db,
        ):
            continue

        if expire_recovery_if_needed(recovery):
            db.flush()

        visible.append(recovery)

    db.commit()

    return [
        serialize_recovery(recovery)
        for recovery in visible
    ]


@router.get(
    "/{recovery_id}",
    response_model=RecoveryResponse,
)
def get_recovery(
    recovery_id: str,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    recovery = db.get(
        RecoveryRequest,
        recovery_id,
    )

    if recovery is None:
        raise HTTPException(
            status_code=404,
            detail="Recovery request not found.",
        )

    policy = db.get(
        Policy,
        recovery.policy_id,
    )

    if policy is None or not can_view_recovery(
        user,
        policy,
        db,
    ):
        raise HTTPException(
            status_code=404,
            detail="Recovery request not found.",
        )

    refresh_expiry(
        recovery,
        db,
    )

    return serialize_recovery(recovery)


@router.post(
    "/{recovery_id}/approve",
    response_model=RecoveryResponse,
)
def approve_recovery(
    recovery_id: str,
    data: RecoveryApprovalInput,
    db: Session = Depends(get_db),
    user=Depends(require_roles("trustee", "admin")),
):
    if data.recovery_id != recovery_id:
        raise HTTPException(
            status_code=400,
            detail="Recovery ID mismatch.",
        )

    # Lock the recovery row while processing an approval.
    recovery = db.scalar(
        select(RecoveryRequest)
        .where(
            RecoveryRequest.id == recovery_id
        )
        .with_for_update()
    )

    if recovery is None:
        raise HTTPException(
            status_code=404,
            detail="Recovery request not found.",
        )

    if expire_recovery_if_needed(recovery):
        db.commit()

        raise HTTPException(
            status_code=410,
            detail="This recovery request has expired.",
        )

    if recovery.status != "PENDING":
        raise HTTPException(
            status_code=409,
            detail="This recovery request is no longer pending.",
        )

    policy = db.get(
        Policy,
        recovery.policy_id,
    )

    if policy is None or not policy.active:
        raise HTTPException(
            status_code=409,
            detail=(
                "The associated policy is unavailable "
                "or inactive."
            ),
        )

    if (
        policy.version != recovery.policy_version
        or policy.epoch != recovery.policy_epoch
    ):
        raise HTTPException(
            status_code=409,
            detail=(
                "The policy changed after this recovery "
                "request was created."
            ),
        )

    if not policy.policy_tree:
        raise HTTPException(
            status_code=409,
            detail="This policy has no structured access policy.",
        )

    trustee = db.get(
        Trustee,
        data.trustee_id,
    )

    if trustee is None or not trustee.active:
        raise HTTPException(
            status_code=403,
            detail="Trustee does not exist or is inactive.",
        )

    if (
        user.role == "trustee"
        and trustee.user_id != user.id
    ):
        raise HTTPException(
            status_code=403,
            detail=(
                "This account is not linked "
                "to the requested trustee."
            ),
        )

    if trustee.id not in set(policy.trustee_ids or []):
        raise HTTPException(
            status_code=403,
            detail="This trustee is not assigned to the policy.",
        )

    signature_valid = verify_approval_signature(
        signature=data.signature,
        expected_wallet=trustee.wallet_address or "",
        recovery_id=recovery.id,
        policy_id=policy.id,
        trustee_id=trustee.id,
        incident_hash=recovery.incident_hash,
        policy_version=recovery.policy_version,
        policy_epoch=recovery.policy_epoch,
    )

    if not signature_valid:
        raise HTTPException(
            status_code=401,
            detail="Invalid trustee approval signature.",
        )

    existing = db.scalar(
        select(RecoveryApprovalModel).where(
            RecoveryApprovalModel.recovery_id == recovery.id,
            RecoveryApprovalModel.trustee_id == trustee.id,
        )
    )

    if existing is not None:
        raise HTTPException(
            status_code=409,
            detail="This trustee has already approved this recovery.",
        )

    approval = RecoveryApprovalModel(
        id=generate_identifier(),
        recovery_id=recovery.id,
        trustee_id=trustee.id,
        signature=data.signature,
        created_at=datetime.utcnow(),
    )

    try:
        db.add(approval)
        db.flush()

        approved_trustees = set(
            db.scalars(
                select(
                    RecoveryApprovalModel.trustee_id
                ).where(
                    RecoveryApprovalModel.recovery_id == recovery.id
                )
            ).all()
        )

        recovery.approvals = len(
            approved_trustees
        )

        if evaluate(
            policy.policy_tree,
            approved_trustees,
        ):
            now = datetime.utcnow()

            timelock_seconds = (
                policy.timelock_seconds or 0
            )

            recovery.status = "APPROVED"

            recovery.execute_after = now + timedelta(
                seconds=timelock_seconds
            )

        db.commit()
        db.refresh(recovery)

    except IntegrityError as exc:
        db.rollback()

        raise HTTPException(
            status_code=409,
            detail=(
                "This trustee has already approved "
                "this recovery."
            ),
        ) from exc

    except Exception:
        db.rollback()
        raise

    return serialize_recovery(recovery)


@router.post(
    "/{recovery_id}/cancel",
    response_model=RecoveryResponse,
)
def cancel_recovery(
    recovery_id: str,
    data: RecoveryCancel,
    db: Session = Depends(get_db),
    user=Depends(require_roles("owner", "admin", "trustee")),
):
    """Cancel a recovery.

    A recovery that exists on-chain is cancelled only after the backend has independently
    verified the mined ``cancelRecovery`` transaction AND the resulting on-chain state.
    A database-only cancellation of an on-chain recovery is refused.
    """
    recovery = db.scalar(
        select(RecoveryRequest)
        .where(RecoveryRequest.id == recovery_id)
        .with_for_update()
    )

    if recovery is None:
        raise HTTPException(status_code=404, detail="Recovery request not found.")

    policy = db.get(Policy, recovery.policy_id)

    if policy is None:
        raise HTTPException(status_code=404, detail="Associated policy not found.")

    if user.role == "trustee":
        # Only the trustee who initiated this recovery may cancel it (as the contract requires).
        if recovery.requested_by_user_id != user.id:
            raise HTTPException(status_code=403, detail="Only the initiating trustee can cancel this recovery.")
    else:
        ensure_owner_or_admin(user, policy.owner_user_id)

    if expire_recovery_if_needed(recovery):
        db.commit()
        raise HTTPException(status_code=410, detail="This recovery request has expired.")

    if recovery.status not in {"PENDING", "APPROVED"}:
        raise HTTPException(
            status_code=409,
            detail="Only pending or approved recovery requests can be cancelled.",
        )

    # What does the chain say? If we cannot tell, we refuse rather than guess.
    try:
        onchain = blockchain.get_recovery(recovery.id)
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(
            status_code=503,
            detail="Cannot determine the on-chain recovery state, so cancellation was not recorded.",
        ) from exc
    except Exception as exc:  # RPC/transport failure
        raise HTTPException(
            status_code=502,
            detail="Unable to read the on-chain recovery state; cancellation was not recorded.",
        ) from exc

    verified_tx_hash = None

    if onchain.get("exists"):
        chain_state = onchain.get("state")
        if chain_state == "EXECUTED":
            raise HTTPException(status_code=409, detail="This recovery was already executed on-chain.")
        if chain_state == "REQUESTED" and not data.transaction_hash:
            raise HTTPException(
                status_code=409,
                detail=(
                    "This recovery is registered on-chain. Submit cancelRecovery on-chain first, "
                    "then provide the mined transaction hash."
                ),
            )
        if data.transaction_hash:
            verify_onchain_cancellation(recovery.id, data.transaction_hash)
            verified_tx_hash = data.transaction_hash.lower()
        elif chain_state != "CANCELLED":
            raise HTTPException(status_code=409, detail="The on-chain recovery is not cancelled.")
        # chain_state == "CANCELLED" without a hash: the chain is the source of truth; sync.

    recovery.status = "CANCELLED"
    recovery.cancelled_at = datetime.utcnow()
    recovery.cancellation_reason = data.reason
    recovery.cancel_tx_hash = verified_tx_hash

    db.commit()
    db.refresh(recovery)

    record_domain_event(
        db,
        actor_user_id=user.id,
        action="RECOVERY_CANCELLED",
        route=f"/api/recovery/{recovery.id}",
    )

    return serialize_recovery(recovery)
