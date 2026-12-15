"""V1 cross-language compatibility: TypeScript-created assets must open in Python.

Fixtures live in test-vectors/v1 (frozen assets created by the browser code).
The flat GF(256) reconstruction below is a deliberately INDEPENDENT implementation written from the
documented share format, so it also checks the format description in docs/V1_SHARE_FORMATS.md.
"""
import base64
import json
from pathlib import Path

import pytest

from app.crypto.commitments import create_share_commitment
from app.crypto.encryption import EncryptedPayload, decrypt
from app.crypto.policy_sharing import is_tree_share, reconstruct_secret_by_policy
from app.crypto.share_encryption import decrypt_share

VEC = Path(__file__).resolve().parents[2] / "test-vectors" / "v1"
load = lambda name: json.loads((VEC / name).read_text())


def decrypt_all(fx):
    out = {}
    for t in fx["trustees"]:
        pkg = next(s for s in fx["bundle"]["shares"] if s["trustee_id"] == t["id"])
        value = decrypt_share(pkg["encrypted_share"], trustee_private_key=t["private_key"])
        # Python and TypeScript compute the same commitment over the same canonical string
        assert create_share_commitment(value, policy_id=fx["policy_id"], trustee_id=t["id"], epoch=fx["epoch"]) == pkg["commitment"]
        out[t["id"]] = value
    return out


def open_asset(fx, key: bytes) -> str:
    b = fx["bundle"]
    aad = base64.b64decode(b["aad"]) if b.get("aad") else None
    return decrypt(EncryptedPayload(b["ciphertext"], b["nonce"], b["aad"]), key, associated_data=aad).decode()


# ---- independent flat GF(256) implementation (AES polynomial 0x11b) -----------------
def gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return r


def ginv(a):
    r, e = 1, 254
    while e:
        if e & 1:
            r = gmul(r, a)
        a = gmul(a, a)
        e >>= 1
    return r


def flat_reconstruct(share_values):
    pts = []
    for v in share_values:
        item = json.loads(v)
        assert item["scheme"] == "deaddrop-gf256-v1"
        pts.append((item["x"], base64.b64decode(item["y"])))
    assert len({x for x, _ in pts}) == len(pts)
    out = bytearray(len(pts[0][1]))
    for i, (xi, yi) in enumerate(pts):
        coef = 1
        for j, (xj, _) in enumerate(pts):
            if i != j:
                coef = gmul(coef, gmul(xj, ginv(xi ^ xj)))
        for k, byte in enumerate(yi):
            out[k] ^= gmul(byte, coef)
    return bytes(out)


# ---------------------------------------------------------------------------------
def test_frozen_flat_asset_opens_with_an_independent_python_implementation():
    fx = load("legacy_flat_asset.json")
    shares = decrypt_all(fx)                       # TS envelopes decrypt in Python
    assert all(json.loads(v)["scheme"] == "deaddrop-gf256-v1" and not is_tree_share(v) for v in shares.values())
    for pair in (("a", "b"), ("a", "c"), ("b", "c")):
        key = flat_reconstruct([shares[i] for i in pair])
        assert open_asset(fx, key) == fx["plaintext"]
    wrong_key = flat_reconstruct([shares["a"], shares["a"].replace('"x":1', '"x":9')])  # not a valid pair of points
    assert wrong_key != flat_reconstruct([shares["a"], shares["b"]])
    with pytest.raises(ValueError, match="authentication tag is invalid"):   # wrong key: AES-GCM authentication fails
        open_asset(fx, wrong_key)


def test_frozen_tree_asset_reconstructs_in_python_and_cross_branch_is_rejected():
    fx = load("tree_asset.json")
    shares = decrypt_all(fx)
    assert all(is_tree_share(v) for v in shares.values())
    for ids in (["a", "b"], ["c", "d"]):
        key = reconstruct_secret_by_policy(fx["tree"], [shares[i] for i in ids])
        assert key.hex() == fx["aes_key_hex"]
        assert open_asset(fx, key) == fx["plaintext"]
    with pytest.raises(ValueError):
        reconstruct_secret_by_policy(fx["tree"], [shares["a"], shares["c"]])
    assert fx["decrypted_shares"] == shares        # export matches what Python independently decrypted


def test_python_created_tree_shares_reconstruct_in_python_too():
    fx = load("py_tree_shares.json")
    for ids in (["a", "b"], ["c", "d"]):
        assert reconstruct_secret_by_policy(fx["tree"], [fx["shares"][i] for i in ids]).hex() == fx["secret_hex"]


def test_the_two_formats_are_distinguishable_by_their_scheme_field_only():
    flat = decrypt_all(load("legacy_flat_asset.json"))
    tree = decrypt_all(load("tree_asset.json"))
    assert {json.loads(v)["scheme"] for v in flat.values()} == {"deaddrop-gf256-v1"}
    assert {json.loads(v)["scheme"] for v in tree.values()} == {"deaddrop-tree-v1"}
    with pytest.raises(ValueError):                 # a flat share is never accepted as a tree share
        reconstruct_secret_by_policy(load("tree_asset.json")["tree"], [flat["a"], flat["b"]])


def test_asset_created_by_the_original_release_opens_with_independent_python():
    """The fixture was produced by the unmodified code of the first upload (older than the code under test)."""
    fx = load("original_release_flat_asset.json")
    assert "first uploaded" in fx["provenance"]
    shares = decrypt_all(fx)
    for pair in (("a", "b"), ("a", "c"), ("b", "c")):
        assert open_asset(fx, flat_reconstruct([shares[i] for i in pair])) == fx["plaintext"]
