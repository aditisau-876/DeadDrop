"""DEK / KCV derivation and context-bound HPKE envelopes (DeadDrop v2)."""
from __future__ import annotations

from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

from . import canonical as C
from . import hpke
from . import ristretto255 as R

PROTOCOL = "DeadDrop/v2"


def _hkdf(ikm: bytes, salt: bytes | None, info: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def derive_dek(s: int, kdf_salt: bytes, asset_id: str, policy_id: str, key_generation: int) -> bytes:
    """AES-256 DEK from the master scalar.  The salt is random per key generation."""
    if len(kdf_salt) != 32:
        raise ValueError("kdf_salt must be 32 bytes")
    info = C.encode(PROTOCOL, "dek", asset_id, policy_id, key_generation)
    return _hkdf(R.scalar_to_bytes(s), kdf_salt, info)


def derive_kcv(s: int, asset_id: str, policy_id: str, key_generation: int) -> bytes:
    """Key-confirmation tag, bound to asset, policy and key generation."""
    prk_salt = C.encode(PROTOCOL, "kcv-salt")
    info = C.encode(PROTOCOL, "kcv", asset_id, policy_id, key_generation)
    return _hkdf(R.scalar_to_bytes(s), prk_salt, info)


@dataclass(frozen=True)
class EnvelopeContext:
    chain_id: int
    contract_address: str  # 0x-prefixed hex, lower-cased by the builder
    asset_id: str
    policy_id: str
    governance_version: int
    membership_hash: bytes
    key_generation: int
    epoch: int
    trustee_id: str
    recipient_public_key: bytes
    envelope_type: str = "share-bundle"


def build_info(ctx: EnvelopeContext) -> bytes:
    return C.encode(
        PROTOCOL,
        "envelope",
        ctx.chain_id,
        ctx.contract_address.lower(),
        ctx.asset_id,
        ctx.policy_id,
        ctx.governance_version,
        ctx.membership_hash,
        ctx.key_generation,
        ctx.epoch,
        ctx.trustee_id,
        ctx.recipient_public_key,
    )


def build_aad(ctx: EnvelopeContext) -> bytes:
    return C.encode(PROTOCOL, "aad", C.sha256(build_info(ctx)), ctx.envelope_type)


def encode_share_bundle(shares: dict[int, tuple[int, int]]) -> bytes:
    parts: list[bytes | str | int] = []
    for leaf in sorted(shares):
        y, yb = shares[leaf]
        parts.append(C.encode(leaf, R.scalar_to_bytes(y), R.scalar_to_bytes(yb)))
    return C.encode(len(parts), *parts)


def decode_share_bundle(data: bytes) -> dict[int, tuple[int, int]]:
    def read(buf: bytes, pos: int) -> tuple[bytes, int]:
        if pos + 4 > len(buf):
            raise ValueError("truncated")
        n = int.from_bytes(buf[pos : pos + 4], "big")
        if pos + 4 + n > len(buf):
            raise ValueError("truncated")
        return buf[pos + 4 : pos + 4 + n], pos + 4 + n

    count_raw, pos = read(data, 0)
    if len(count_raw) != 8:
        raise ValueError("malformed share bundle")
    count = int.from_bytes(count_raw, "big")
    if count > 64:
        raise ValueError("too many shares in bundle")
    out: dict[int, tuple[int, int]] = {}
    for _ in range(count):
        blob, pos = read(data, pos)
        idx_raw, p = read(blob, 0)
        y_raw, p = read(blob, p)
        yb_raw, p = read(blob, p)
        idx = int.from_bytes(idx_raw, "big")
        if len(idx_raw) != 8 or len(y_raw) != 32 or len(yb_raw) != 32:
            raise ValueError("malformed share bundle")
        if idx in out or p != len(blob):
            raise ValueError("malformed share bundle")
        out[idx] = (R.scalar_from_bytes(y_raw), R.scalar_from_bytes(yb_raw))
    if pos != len(data):
        raise ValueError("trailing bytes")
    return out


def seal_envelope(ctx: EnvelopeContext, shares: dict[int, tuple[int, int]], ephemeral_sk: bytes | None = None):
    return hpke.seal(
        ctx.recipient_public_key, build_info(ctx), build_aad(ctx), encode_share_bundle(shares), ephemeral_sk
    )


def open_envelope(ctx: EnvelopeContext, recipient_sk: bytes, enc: bytes, ciphertext: bytes):
    plaintext = hpke.open_(recipient_sk, enc, build_info(ctx), build_aad(ctx), ciphertext)
    return decode_share_bundle(plaintext)
