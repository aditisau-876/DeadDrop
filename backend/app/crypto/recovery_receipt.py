"""Opaque recovery receipt (V1 suite).

Why this exists
---------------
The recovery used to record ``keccak256(plaintext)`` on-chain.  For a guessable secret (a short
password, a PIN, a seed phrase fragment) anyone can hash candidate plaintexts and compare, so
publishing it leaks the secret to offline guessing.

The receipt instead is
    receipt = HMAC-SHA256( HKDF-SHA256(ikm = recovered AES-256 key, info = "DeadDrop/v1/recovery-receipt/key"),
                           canonical(recovery_id, asset_id, policy_id, epoch) )
It never touches the plaintext, and its only secret input is a uniformly random 256-bit key, so it
cannot be used to test guesses about the plaintext.  It is bound to the recovery, asset, policy and
epoch, so it cannot be replayed for another recovery.

What it is NOT
--------------
It is client-reported key-confirmation evidence.  Anyone who holds the asset key can recompute and
compare it; the backend and the contract cannot verify that a decryption happened, and an on-chain
value is never proof of successful decryption.  Zero-knowledge proof of recovery is a separate,
future milestone.
"""
from __future__ import annotations

import hashlib
import hmac
import struct

KEY_INFO = b"DeadDrop/v1/recovery-receipt/key"


def _lp(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def canonical(
    recovery_id: str, asset_id: str, policy_id: str, epoch: int, chain_id: int, contract_address: str
) -> bytes:
    """Domain-separated, unambiguous input: protocol label, recovery, asset, policy, epoch, chain, contract."""
    for number in (epoch, chain_id):
        if not 0 <= number < 2**64:
            raise ValueError("number out of range")
    return (
        _lp(b"DeadDrop/v1/recovery-receipt")
        + _lp(recovery_id.encode("utf-8"))
        + _lp(asset_id.encode("utf-8"))
        + _lp(policy_id.encode("utf-8"))
        + _lp(struct.pack(">Q", epoch))
        + _lp(struct.pack(">Q", chain_id))
        + _lp(contract_address.lower().encode("utf-8"))
    )


def _hkdf_sha256_32(ikm: bytes, info: bytes) -> bytes:
    prk = hmac.new(b"\x00" * 32, ikm, hashlib.sha256).digest()  # empty salt = zeros (RFC 5869)
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


def compute_recovery_receipt(
    aes_key: bytes, recovery_id: str, asset_id: str, policy_id: str, epoch: int,
    chain_id: int, contract_address: str,
) -> str:
    if len(aes_key) != 32:
        raise ValueError("The recovered AES-256 key must be 32 bytes.")
    receipt_key = _hkdf_sha256_32(aes_key, KEY_INFO)
    mac = hmac.new(receipt_key, canonical(recovery_id, asset_id, policy_id, epoch, chain_id, contract_address), hashlib.sha256).digest()
    return "0x" + mac.hex()
