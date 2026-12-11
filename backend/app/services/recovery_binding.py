"""Bind a recovery to its asset (and policy version/epoch) through the on-chain incident hash.

The contract's ``requestRecovery`` has no asset parameter, but it stores ``incidentHash`` and every
trustee approval signs the same incident string.  We therefore make the incident string a
commitment to the asset:

    incident = "dd1-incident:" + SHA-256(canonical(recovery_id, asset_id, policy_id,
                                                      policy_version, policy_epoch, client_nonce))

The chain stores keccak256(incident); the backend recomputes the string from database fields and the
stored nonce, so an on-chain recovery cannot be silently re-pointed at another asset.  Legacy recoveries
(no nonce) are policy-level and are left unchanged.
"""
from __future__ import annotations

import hashlib
import struct

PREFIX = "dd1-incident:"
MAX_NONCE = 128


def _lp(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def compute_incident(
    *, recovery_id: str, asset_id: str | None, policy_id: str,
    policy_version: int, policy_epoch: int, nonce: str,
) -> str:
    if not nonce or len(nonce) > MAX_NONCE:
        raise ValueError("The incident nonce must be 1..128 characters.")
    for number in (policy_version, policy_epoch):
        if not 0 <= number < 2**64:
            raise ValueError("version/epoch out of range")
    blob = b"".join(
        _lp(part)
        for part in (
            b"DeadDrop/v1/incident",
            recovery_id.encode("utf-8"),
            (asset_id or "").encode("utf-8"),
            policy_id.encode("utf-8"),
            struct.pack(">Q", policy_version),
            struct.pack(">Q", policy_epoch),
            nonce.encode("utf-8"),
        )
    )
    return PREFIX + hashlib.sha256(blob).hexdigest()


def binding_matches(recovery) -> bool:
    """True for legacy recoveries (nothing to check) or when the stored incident is the commitment."""
    nonce = getattr(recovery, "incident_nonce", None)
    if not nonce:
        return True
    expected = compute_incident(
        recovery_id=recovery.id, asset_id=recovery.asset_id, policy_id=recovery.policy_id,
        policy_version=recovery.policy_version, policy_epoch=recovery.policy_epoch, nonce=nonce,
    )
    return expected == recovery.incident_hash
