"""V1 lifecycle at the cryptography + policy-evaluation level (NO chain, NO HTTP).

This is NOT the end-to-end test: it exercises the real V1 modules (policy tree sharing, X25519/AES-GCM
envelopes, SHA-256 commitments, the backend's policy evaluator, the opaque receipt, rotation) in the same
order the application does.  The full-stack version is tests/e2e/test_v1_end_to_end.py.
"""
import base64
import json

import pytest
from cryptography.exceptions import InvalidTag

from app.crypto.commitments import create_share_commitment
from app.crypto.encryption import EncryptedPayload, decrypt, encrypt, generate_key
from app.crypto.policy_sharing import reconstruct_secret_by_policy, split_secret_by_policy
from app.crypto.recovery_receipt import compute_recovery_receipt
from app.crypto.share_encryption import decrypt_share, encrypt_share_for_trustee, generate_trustee_key_pair
from app.services.access_structure import evaluate

SECRET = b"lifecycle secret"
IDS = ["a", "b", "c", "d"]
TREE = {
    "type": "OR",
    "children": [
        {"type": "AND", "children": [{"type": "LEAF", "trustee_id": "a"}, {"type": "LEAF", "trustee_id": "b"}]},
        {"type": "AND", "children": [{"type": "LEAF", "trustee_id": "c"}, {"type": "LEAF", "trustee_id": "d"}]},
    ],
}
POLICY, ASSET = "policy-1", "asset-1"


def protect(key, epoch, keypairs):
    """Owner side: split along the policy, encrypt each share for its trustee, commit to it."""
    shares = split_secret_by_policy(key, TREE, IDS)
    rows = {}
    for t in IDS:
        rows[t] = {
            "encrypted_share": encrypt_share_for_trustee(shares[t], trustee_public_key=keypairs[t].public_key, policy_id=POLICY, trustee_id=t, epoch=epoch),
            "commitment": create_share_commitment(shares[t], policy_id=POLICY, trustee_id=t, epoch=epoch),
        }
    return rows


def release(rows, keypairs, approved, epoch):
    """Trustee side: only trustees whose approvals satisfy the policy may receive/decrypt shares."""
    if not evaluate(TREE, set(approved)):
        raise PermissionError("approvals do not satisfy the policy")
    out = {}
    for t in approved:
        value = decrypt_share(rows[t]["encrypted_share"], trustee_private_key=keypairs[t].private_key)
        assert create_share_commitment(value, policy_id=POLICY, trustee_id=t, epoch=epoch) == rows[t]["commitment"]
        out[t] = value
    return out


def test_full_v1_lifecycle():
    keypairs = {t: generate_trustee_key_pair() for t in IDS}
    key = generate_key()
    aad = f"deaddrop:asset:{POLICY}:1".encode()
    asset = encrypt(SECRET, key, associated_data=aad)
    rows = protect(key, 1, keypairs)

    # approvals: a cross-branch pair is not enough, so nothing is released
    with pytest.raises(PermissionError):
        release(rows, keypairs, ["a", "c"], 1)
    with pytest.raises(PermissionError):
        release(rows, keypairs, ["a"], 1)

    # a complete branch is released, commitments verify, the key is reconstructed and the asset opens
    released = release(rows, keypairs, ["a", "b"], 1)
    recovered = reconstruct_secret_by_policy(TREE, list(released.values()))
    assert recovered == key
    assert decrypt(EncryptedPayload(asset.ciphertext, asset.nonce, asset.aad), recovered, associated_data=aad) == SECRET

    # unauthorised combinations cannot reconstruct even if the shares were obtained some other way
    everything = {t: decrypt_share(rows[t]["encrypted_share"], trustee_private_key=keypairs[t].private_key) for t in IDS}
    for bad in (["a", "c"], ["b", "d"], ["a", "d"], ["a"], ["c"]):
        with pytest.raises(ValueError):
            reconstruct_secret_by_policy(TREE, [everything[t] for t in bad])

    # the recovery receipt is opaque and bound to this recovery (it never contains the plaintext)
    receipt = compute_recovery_receipt(recovered, "rec-1", ASSET, POLICY, 1, 31337, "0x5FbDB2315678afecb367f032d93F642f64180aa3")
    assert SECRET.hex() not in receipt and receipt != compute_recovery_receipt(recovered, "rec-2", ASSET, POLICY, 1, 31337, "0x5FbDB2315678afecb367f032d93F642f64180aa3")

    # rotation: fresh shares for epoch 2, same key and ciphertext
    rows2 = protect(recovered, 2, keypairs)
    released2 = release(rows2, keypairs, ["c", "d"], 2)
    assert reconstruct_secret_by_policy(TREE, list(released2.values())) == key
    assert decrypt(EncryptedPayload(asset.ciphertext, asset.nonce, asset.aad), key, associated_data=aad) == SECRET

    # epochs are carried in the envelope and bound into its key derivation and AAD:
    envelope = lambda blob: json.loads(base64.b64decode(blob))
    assert envelope(rows["a"]["encrypted_share"])["epoch"] == 1 and envelope(rows2["a"]["encrypted_share"])["epoch"] == 2
    forged = envelope(rows["a"]["encrypted_share"])
    forged["epoch"] = 2                      # relabel an epoch-1 envelope as epoch 2
    relabelled = base64.b64encode(json.dumps(forged).encode()).decode()
    with pytest.raises(InvalidTag):          # the key derivation no longer matches: AES-GCM authentication fails
        decrypt_share(relabelled, trustee_private_key=keypairs["a"].private_key)
    # NOTE: the Python helper trusts the envelope's own context; callers (the browser, which enforces the
    # expected policy/trustee/epoch in decryptTrusteeShare) must compare it with what they expect.
    assert create_share_commitment(everything["a"], policy_id=POLICY, trustee_id="a", epoch=2) != rows2["a"]["commitment"]
    assert rows["a"]["commitment"] != rows2["a"]["commitment"]

    # mixed epochs never recover the key
    stale_a = everything["a"]
    fresh_b = decrypt_share(rows2["b"]["encrypted_share"], trustee_private_key=keypairs["b"].private_key)
    wrong = reconstruct_secret_by_policy(TREE, [stale_a, fresh_b])
    assert wrong != key
    with pytest.raises(ValueError, match="authentication tag is invalid"):
        decrypt(EncryptedPayload(asset.ciphertext, asset.nonce, asset.aad), wrong, associated_data=aad)
