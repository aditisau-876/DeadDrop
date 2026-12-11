"""Pure, side-effect-free checks applied to on-chain evidence (V1 recovery lifecycle).

The backend never trusts a frontend-submitted transaction hash.  Each endpoint reads the
mined transaction and the resulting contract state, then passes the facts it read to the
functions below.  They take plain values so every rule is unit-tested without a node.
"""
from __future__ import annotations

from typing import Iterable


class ChainCheckError(ValueError):
    """The supplied on-chain evidence does not satisfy a protocol rule."""


def norm(address: str | None) -> str:
    return (address or "").strip().lower()


def _require_sender(tx_from: str, allowed: Iterable[str], message: str) -> None:
    allowed_set = {norm(a) for a in allowed if a}
    if not allowed_set or norm(tx_from) not in allowed_set:
        raise ChainCheckError(message)


def require_chain_id(tx_chain_id: int | None, configured_chain_id: int) -> None:
    """Legacy transactions may omit chainId; when present it must match."""
    if tx_chain_id is not None and int(tx_chain_id) != int(configured_chain_id):
        raise ChainCheckError("The transaction was signed for a different chain.")


def check_owner_sender(*, tx_from: str, contract_owner: str) -> None:
    """Owner-only contract functions (policy/asset registration, rotation)."""
    _require_sender(tx_from, [contract_owner], "The transaction was not sent from the contract owner wallet.")


def check_request_sender(
    *,
    tx_from: str,
    onchain_requester: str,
    contract_owner: str,
    initiator_trustee_wallet: str | None,
) -> None:
    """requestRecovery must come from the party the database says initiated it.

    * owner/admin-initiated  -> sent by the contract owner;
    * trustee-initiated      -> sent by that trustee's registered wallet.
    The on-chain requester must equal the transaction sender in both cases.
    """
    if norm(onchain_requester) != norm(tx_from):
        raise ChainCheckError("On-chain requester does not match the transaction sender.")
    if initiator_trustee_wallet:
        _require_sender(
            tx_from, [initiator_trustee_wallet],
            "The transaction was not sent from the initiating trustee's registered wallet.",
        )
    else:
        _require_sender(
            tx_from, [contract_owner],
            "The transaction was not sent from the contract owner wallet.",
        )


def check_cancellation(
    *,
    function_name: str,
    decoded_recovery_id: str,
    expected_recovery_id: str,
    tx_from: str,
    onchain_requester: str,
    contract_owner: str,
    onchain_state: str,
) -> None:
    """Cancellation counts only if the mined call AND the resulting state agree."""
    if function_name != "cancelRecovery":
        raise ChainCheckError("The transaction did not call cancelRecovery.")
    if decoded_recovery_id != expected_recovery_id:
        raise ChainCheckError("The transaction cancels a different recovery.")
    _require_sender(
        tx_from, [onchain_requester, contract_owner],
        "Only the on-chain requester or the contract owner can cancel a recovery.",
    )
    if onchain_state != "CANCELLED":
        raise ChainCheckError("The on-chain recovery is not in the CANCELLED state.")


def check_execution_sender(
    *,
    tx_from: str,
    onchain_requester: str,
    contract_owner: str,
    trustee_wallets: Iterable[str],
) -> None:
    _require_sender(
        tx_from, [onchain_requester, contract_owner, *trustee_wallets],
        "The execution transaction was not sent by an authorised executor.",
    )


def release_blocked_reason(onchain_state: str) -> str | None:
    """Share release follows verified chain state, never the database alone."""
    if onchain_state in {"REQUESTED", "EXECUTED"}:
        return None
    if onchain_state == "CANCELLED":
        return "The on-chain recovery was cancelled."
    return "The on-chain recovery is not active."


def execution_readiness(
    *,
    onchain_state: str,
    policy_satisfied: bool,
    now_ts: int,
    execute_after: int,
    expires_at: int,
    policy_current: bool,
) -> tuple[bool, str]:
    """Readiness uses the contract's real policy evaluation, never a flat quorum."""
    if onchain_state != "REQUESTED":
        return False, "The on-chain recovery is not pending execution."
    if not policy_current:
        return False, "The on-chain policy version or epoch changed."
    if not policy_satisfied:
        return False, "The on-chain approvals do not satisfy the registered policy."
    if now_ts < execute_after:
        return False, "The on-chain timelock is still active."
    if now_ts >= expires_at:
        return False, "The on-chain recovery has expired."
    return True, "Ready"
