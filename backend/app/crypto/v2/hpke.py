"""RFC 9180 HPKE, base mode, single-shot - REFERENCE implementation for vectors.

Suite (fixed):  DHKEM(X25519, HKDF-SHA256) 0x0020 / HKDF-SHA256 0x0001 /
                AES-256-GCM 0x0002   (AES-128-GCM 0x0001 is supported only so the
                RFC 9180 Appendix A.1.1 vector can be reproduced in tests).
No custom salt and no modification of the key schedule.  Production TypeScript
uses hpke-js; this module exists so that vectors are cross-checked against an
independent implementation (the ``cryptography`` library) and the RFC vectors.
"""
from __future__ import annotations

import hashlib
import hmac
import os

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization

KEM_ID, KDF_ID = 0x0020, 0x0001
AEAD_AES128, AEAD_AES256 = 0x0001, 0x0002
_NK = {AEAD_AES128: 16, AEAD_AES256: 32}
NN = 12


class HpkeError(ValueError):
    pass


def _i2osp(n: int, length: int) -> bytes:
    return n.to_bytes(length, "big")


def _extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt or b"\x00" * 32, ikm, hashlib.sha256).digest()


def _expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([i]), hashlib.sha256).digest()
        out += block
        i += 1
    return out[:length]


def _kem_suite() -> bytes:
    return b"KEM" + _i2osp(KEM_ID, 2)


def _hpke_suite(aead: int) -> bytes:
    return b"HPKE" + _i2osp(KEM_ID, 2) + _i2osp(KDF_ID, 2) + _i2osp(aead, 2)


def _labeled_extract(suite: bytes, salt: bytes, label: bytes, ikm: bytes) -> bytes:
    return _extract(salt, b"HPKE-v1" + suite + label + ikm)


def _labeled_expand(suite: bytes, prk: bytes, label: bytes, info: bytes, length: int) -> bytes:
    return _expand(prk, _i2osp(length, 2) + b"HPKE-v1" + suite + label + info, length)


def _dh(sk: bytes, pk: bytes) -> bytes:
    shared = X25519PrivateKey.from_private_bytes(sk).exchange(X25519PublicKey.from_public_bytes(pk))
    if shared == b"\x00" * 32:
        raise HpkeError("Low-order X25519 public key.")
    return shared


def public_key(sk: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(sk).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def _extract_and_expand(dh: bytes, kem_context: bytes) -> bytes:
    suite = _kem_suite()
    eae_prk = _labeled_extract(suite, b"", b"eae_prk", dh)
    return _labeled_expand(suite, eae_prk, b"shared_secret", kem_context, 32)


def _key_schedule(aead: int, shared_secret: bytes, info: bytes) -> tuple[bytes, bytes]:
    suite = _hpke_suite(aead)
    psk_id_hash = _labeled_extract(suite, b"", b"psk_id_hash", b"")
    info_hash = _labeled_extract(suite, b"", b"info_hash", info)
    context = b"\x00" + psk_id_hash + info_hash  # mode_base = 0
    secret = _labeled_extract(suite, shared_secret, b"secret", b"")
    key = _labeled_expand(suite, secret, b"key", context, _NK[aead])
    nonce = _labeled_expand(suite, secret, b"base_nonce", context, NN)
    return key, nonce


def seal(
    recipient_pk: bytes,
    info: bytes,
    aad: bytes,
    plaintext: bytes,
    ephemeral_sk: bytes | None = None,
    aead: int = AEAD_AES256,
) -> tuple[bytes, bytes]:
    """Returns (enc, ciphertext).  ``ephemeral_sk`` is for test vectors only."""
    sk_e = ephemeral_sk if ephemeral_sk is not None else os.urandom(32)
    enc = public_key(sk_e)
    shared = _extract_and_expand(_dh(sk_e, recipient_pk), enc + recipient_pk)
    key, nonce = _key_schedule(aead, shared, info)
    return enc, AESGCM(key).encrypt(nonce, plaintext, aad)


def open_(recipient_sk: bytes, enc: bytes, info: bytes, aad: bytes, ciphertext: bytes, aead: int = AEAD_AES256) -> bytes:
    pk_r = public_key(recipient_sk)
    shared = _extract_and_expand(_dh(recipient_sk, enc), enc + pk_r)
    key, nonce = _key_schedule(aead, shared, info)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except Exception as exc:  # InvalidTag
        raise HpkeError("HPKE decryption failed.") from exc
