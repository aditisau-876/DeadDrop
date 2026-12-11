
from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session
from web3.exceptions import Web3Exception

from app.api.blockchain import blockchain, require_blockchain
from app.blockchain.client import Web3
from app.core.config import settings
from app.services import chain_checks
from app.services.chain_checks import ChainCheckError
from app.core.security import ensure_owner_or_admin, require_roles
from app.db.database import get_db
from app.models.policy import Policy
from app.models.share_rotation_attempt import ShareRotationAttempt
from app.schemas.share_rotation import (
    OnchainRotationRevertedRequest,
    OnchainRotationSubmissionRequest,
    ShareRotationRequest,
)
from app.services.share_rotation import validate_rotation_request


router = APIRouter(
    prefix="/api/policies",
    tags=["Share Epoch Rotation"],
)

MIN_REVERT_CONFIRMATIONS = 6


def _normalize_hash(value: str) -> str:
    normalized = value.strip().lower()

    if not normalized.startswith("0x"):
        normalized = "0x" + normalized

    if len(normalized) != 66:
        raise HTTPException(
            status_code=422,
            detail="Invalid transaction hash.",
        )

    try:
        bytes.fromhex(normalized[2:])
    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail="Invalid transaction hash.",
        ) from exc

    return normalized


def _get_owned_policy(
    db: Session,
    policy_id: str,
    user,
) -> Policy:
    policy = db.scalar(
        select(Policy)
        .where(Policy.id == policy_id)
        .with_for_update()
    )

    if policy is None:
        raise HTTPException(
            status_code=404,
            detail="Policy not found.",
        )

    ensure_owner_or_admin(
        user,
        policy.owner_user_id,
    )

    return policy


@router.post("/{policy_id}/rotate-shares/onchain/submit")
def record_rotation_submission(
    policy_id: str,
    data: OnchainRotationSubmissionRequest,
    db: Session = Depends(get_db),
    user=Depends(require_roles("owner", "admin")),
):
    """
    Bind the wallet transaction hash to the exact durable rotation attempt.

    The frontend calls this immediately after MetaMask returns a transaction
    hash, before waiting for the transaction receipt.
    """

    normalized_hash = _normalize_hash(
        data.transaction_hash
    )

    try:
        _get_owned_policy(
            db,
            policy_id,
            user,
        )

        attempt = db.scalar(
            select(ShareRotationAttempt)
            .where(
                ShareRotationAttempt.id == data.attempt_id,
                ShareRotationAttempt.policy_id == policy_id,
            )
            .with_for_update()
        )

        if attempt is None:
            raise HTTPException(
                status_code=404,
                detail="The prepared rotation attempt was not found.",
            )

        if attempt.status == "FINALIZED":
            if attempt.transaction_hash == normalized_hash:
                return {
                    "attempt_id": attempt.id,
                    "status": attempt.status,
                    "transaction_hash": normalized_hash,
                    "idempotent": True,
                }

            raise HTTPException(
                status_code=409,
                detail=(
                    "This attempt has already been finalized "
                    "with another transaction."
                ),
            )

        if attempt.status == "SUBMITTED":
            if attempt.transaction_hash == normalized_hash:
                return {
                    "attempt_id": attempt.id,
                    "status": attempt.status,
                    "transaction_hash": normalized_hash,
                    "idempotent": True,
                }

            raise HTTPException(
                status_code=409,
                detail=(
                    "A different transaction hash is already "
                    "recorded for this attempt."
                ),
            )

        if attempt.status != "PREPARED":
            raise HTTPException(
                status_code=409,
                detail=(
                    f"This attempt cannot accept a transaction "
                    f"in status {attempt.status}."
                ),
            )

        if attempt.transaction_hash not in (
            None,
            normalized_hash,
        ):
            raise HTTPException(
                status_code=409,
                detail=(
                    "This attempt is already associated "
                    "with another transaction hash."
                ),
            )

        duplicate = db.scalar(
            select(ShareRotationAttempt.id)
            .where(
                ShareRotationAttempt.transaction_hash
                == normalized_hash,
                ShareRotationAttempt.id != attempt.id,
            )
            .limit(1)
        )

        if duplicate is not None:
            raise HTTPException(
                status_code=409,
                detail=(
                    "This transaction hash is already associated "
                    "with another rotation attempt."
                ),
            )

        another_submitted = db.scalar(
            select(ShareRotationAttempt.id)
            .where(
                ShareRotationAttempt.policy_id == policy_id,
                ShareRotationAttempt.status == "SUBMITTED",
                ShareRotationAttempt.id != attempt.id,
            )
            .limit(1)
        )

        if another_submitted is not None:
            raise HTTPException(
                status_code=409,
                detail=(
                    "Another submitted rotation is already "
                    "awaiting reconciliation."
                ),
            )

        attempt.transaction_hash = normalized_hash
        attempt.status = "SUBMITTED"
        attempt.updated_at = datetime.utcnow()

        db.add(attempt)
        db.commit()

        return {
            "attempt_id": attempt.id,
            "status": attempt.status,
            "transaction_hash": normalized_hash,
            "idempotent": False,
        }

    except HTTPException:
        db.rollback()
        raise


@router.post("/{policy_id}/rotate-shares/onchain/reverted")
def close_confirmed_reverted_rotation(
    policy_id: str,
    data: OnchainRotationRevertedRequest,
    db: Session = Depends(get_db),
    user=Depends(require_roles("owner", "admin")),
):
    """
    Release a submitted attempt only after verifying:

    - Its exact transaction is mined unsuccessfully.
    - The transaction has six confirmations.
    - The transaction was sent by the configured contract owner.
    - The calldata matches the saved rotation payload.
    - The policy and asset epochs remain unchanged.
    """

    normalized_hash = _normalize_hash(
        data.transaction_hash
    )

    try:
        policy = _get_owned_policy(
            db,
            policy_id,
            user,
        )

        require_blockchain()

        if data.attempt_id:
            attempt = db.scalar(
                select(ShareRotationAttempt)
                .where(
                    ShareRotationAttempt.id == data.attempt_id,
                    ShareRotationAttempt.policy_id == policy_id,
                )
                .with_for_update()
            )

        else:
            attempt = db.scalar(
                select(ShareRotationAttempt)
                .where(
                    ShareRotationAttempt.policy_id == policy_id,
                    ShareRotationAttempt.transaction_hash
                    == normalized_hash,
                    ShareRotationAttempt.status == "SUBMITTED",
                )
                .with_for_update()
            )

            if attempt is None:
                submitted_attempt_id = db.scalar(
                    select(ShareRotationAttempt.id)
                    .where(
                        ShareRotationAttempt.policy_id == policy_id,
                        ShareRotationAttempt.status == "SUBMITTED",
                    )
                    .limit(1)
                )

                legacy_attempts = db.scalars(
                    select(ShareRotationAttempt)
                    .where(
                        ShareRotationAttempt.policy_id == policy_id,
                        ShareRotationAttempt.status == "PREPARED",
                        ShareRotationAttempt.transaction_hash.is_(None),
                    )
                    .with_for_update()
                ).all()

                if (
                    submitted_attempt_id is None
                    and len(legacy_attempts) == 1
                ):
                    attempt = legacy_attempts[0]

        if attempt is None:
            raise HTTPException(
                status_code=404,
                detail="Rotation attempt not found.",
            )

        if (
            attempt.status == "REVERTED"
            and attempt.transaction_hash == normalized_hash
        ):
            return {
                "attempt_id": attempt.id,
                "status": "REVERTED",
                "transaction_hash": normalized_hash,
                "safe_to_retry": True,
                "idempotent": True,
            }

        if attempt.status not in {"PREPARED", "SUBMITTED"}:
            raise HTTPException(
                status_code=409,
                detail=(
                    "The attempt is not in a state "
                    "that can be closed as reverted."
                ),
            )

        if (
            attempt.transaction_hash is not None
            and attempt.transaction_hash != normalized_hash
        ):
            raise HTTPException(
                status_code=409,
                detail=(
                    "The transaction hash does not "
                    "match this attempt."
                ),
            )

        duplicate_hash_attempt = db.scalar(
            select(ShareRotationAttempt.id)
            .where(
                ShareRotationAttempt.transaction_hash
                == normalized_hash,
                ShareRotationAttempt.id != attempt.id,
            )
            .limit(1)
        )

        if duplicate_hash_attempt is not None:
            raise HTTPException(
                status_code=409,
                detail=(
                    "This transaction hash is already associated "
                    "with another rotation attempt."
                ),
            )

        tx_status = blockchain.verify_transaction(
            normalized_hash
        )

        if (
            not tx_status.get("found")
            or not tx_status.get("mined")
            or tx_status.get("successful") is not False
            or not tx_status.get("to_deadrop_contract")
        ):
            raise HTTPException(
                status_code=409,
                detail=(
                    "The transaction is not a confirmed failed "
                    "transaction to the configured DeadDrop contract. "
                    "The attempt remains locked."
                ),
            )

        confirmations = int(
            tx_status.get("confirmations") or 0
        )

        if confirmations < MIN_REVERT_CONFIRMATIONS:
            raise HTTPException(
                status_code=409,
                detail=(
                    f"The reverted transaction has {confirmations} "
                    f"confirmations; {MIN_REVERT_CONFIRMATIONS} "
                    "are required before safely retrying."
                ),
            )

        rotation_data = ShareRotationRequest.model_validate(
            attempt.payload
        )

        if (
            rotation_data.expected_epoch != attempt.previous_epoch
            or attempt.new_epoch != attempt.previous_epoch + 1
        ):
            raise HTTPException(
                status_code=409,
                detail=(
                    "The saved rotation attempt has "
                    "inconsistent epoch values."
                ),
            )

        context = validate_rotation_request(
            db,
            policy_id,
            rotation_data,
        )

        transaction = blockchain.web3.eth.get_transaction(
            normalized_hash
        )

        try:
            chain_checks.require_chain_id(
                transaction.get("chainId"), settings.blockchain_chain_id
            )
        except ChainCheckError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

        configured_owner = (
            blockchain.contract.functions.owner().call()
        )

        if (
            transaction.get("from") is None
            or Web3.to_checksum_address(transaction["from"])
            != Web3.to_checksum_address(configured_owner)
        ):
            raise HTTPException(
                status_code=409,
                detail=(
                    "The reverted transaction was not submitted "
                    "by the configured contract owner."
                ),
            )

        decoded_function, args = (
            blockchain.contract.decode_function_input(
                transaction["input"]
            )
        )

        if decoded_function.fn_name != "rotatePolicyAssetCommitments":
            raise HTTPException(
                status_code=409,
                detail=(
                    "The failed transaction did not call "
                    "the share-rotation function."
                ),
            )

        actual_wallets = [
            Web3.to_checksum_address(item)
            for item in args["trusteeWallets"]
        ]

        actual_matrix = [
            [
                Web3.to_hex(item).lower()
                for item in row
            ]
            for row in args["newCommitments"]
        ]

        expected_matrix = [
            [
                item.lower()
                for item in row
            ]
            for row in context["commitment_matrix"]
        ]

        if (
            args["policyId"] != policy_id
            or int(args["expectedEpoch"]) != attempt.previous_epoch
            or int(args["newEpoch"]) != attempt.new_epoch
            or list(args["assetIds"]) != context["asset_ids"]
            or actual_wallets != context["trustee_wallets"]
            or actual_matrix != expected_matrix
        ):
            raise HTTPException(
                status_code=409,
                detail=(
                    "The reverted transaction does not match "
                    "the saved rotation payload."
                ),
            )

        onchain_policy = blockchain.get_policy(policy_id)

        if (
            not onchain_policy.get("exists")
            or int(onchain_policy["epoch"]) != attempt.previous_epoch
            or int(onchain_policy["version"]) != policy.version
        ):
            raise HTTPException(
                status_code=409,
                detail=(
                    "The chain policy has changed since the failed "
                    "transaction. The attempt will remain locked "
                    "for manual reconciliation."
                ),
            )

        for asset_id in context["asset_ids"]:
            onchain_asset = blockchain.get_asset(asset_id)

            if (
                not onchain_asset["exists"]
                or int(onchain_asset["epoch"]) != attempt.previous_epoch
            ):
                raise HTTPException(
                    status_code=409,
                    detail=(
                        f"Asset {asset_id} is not at the expected "
                        "previous epoch. The attempt will remain locked."
                    ),
                )

        attempt.transaction_hash = normalized_hash
        attempt.status = "REVERTED"
        attempt.updated_at = datetime.utcnow()

        db.add(attempt)
        db.commit()

        return {
            "attempt_id": attempt.id,
            "status": "REVERTED",
            "transaction_hash": normalized_hash,
            "safe_to_retry": True,
            "idempotent": False,
        }

    except HTTPException:
        db.rollback()
        raise

    except (RuntimeError, ValueError) as exc:
        db.rollback()
        raise HTTPException(
            status_code=503,
            detail=str(exc),
        ) from exc

    except Web3Exception as exc:
        db.rollback()
        raise HTTPException(
            status_code=502,
            detail=(
                "Unable to verify the reverted "
                "rotation transaction."
            ),
        ) from exc
