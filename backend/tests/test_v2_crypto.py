"""DeadDrop v2 cryptographic core: unit, property-style and adversarial tests."""
import hashlib
import itertools
import os

import pytest

from app.crypto.v2 import canonical as C
from app.crypto.v2 import hpke
from app.crypto.v2 import keys as K
from app.crypto.v2 import pedersen as V
from app.crypto.v2 import policy_tree as T
from app.crypto.v2 import ristretto255 as R
from app.crypto.v2.testing import Drbg


def L_(t):
    return {"type": "LEAF", "trustee_id": t}


def AND(*c):
    return {"type": "AND", "children": list(c)}


def OR(*c):
    return {"type": "OR", "children": list(c)}


def THR(t, *c):
    return {"type": "THRESHOLD", "threshold": t, "children": list(c)}


NESTED = OR(AND(L_("a"), L_("b")), AND(L_("c"), L_("d")))
MIXED = OR(AND(L_("a"), L_("b")), THR(2, L_("c"), L_("d"), L_("e")))
REPEATED = THR(2, L_("a"), L_("a"), L_("b"))
SHARED = OR(AND(L_("a"), L_("b")), AND(L_("a"), L_("c")))  # (A&B)|(A&C)


def deal(tree, seed):
    d = Drbg(seed)
    s, r = d.scalar(), d.scalar()
    ct, shares = V.deal(tree, s, r, d.scalar)
    return s, r, ct, shares, d


def trustee_shares(tree, shares, trustees):
    held = T.leaves_by_trustee(tree)
    return {i: shares[i] for t in trustees for i in held[t]}


# ============================================================ group (RFC 9496)
def test_rfc9496_base_point_multiples():
    expected = {
        1: "e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76",
        2: "6a493210f7499cd17fecb510ae0cea23a110e8d5b901f8acadd3095c73a3b919",
        3: "94741f5d5d52755ece4f23f044ee27d5d1ea1e2bd196b462166b16152a9d0259",
    }
    assert R.IDENTITY.encode() == bytes(32)
    for k, hx in expected.items():
        assert R.BASE.mul(k).encode().hex() == hx


def test_rfc9496_hash_to_group_vector():
    data = bytes.fromhex(
        "5d1be09e3d0c82fc538112490e35701979d99e06ca3e2b5b54bffe8b4dc772c1"
        "4d98b696a1bbfb5ca32c436cc61c16563790306c79eaca7705668b47dffe5bb6"
    )
    assert R.from_uniform_bytes(data).encode().hex() == (
        "3066f82a1a747d45120d1740f14358531a8f04bbffe6a819f86dfe50f44a0a46"
    )


def test_group_order_and_roundtrip():
    assert R.BASE.mul(R.L) == R.IDENTITY
    d = Drbg(b"group")
    for _ in range(5):
        p = R.BASE.mul(d.scalar())
        assert R.decode(p.encode()) == p
        assert R.on_curve(p)


def test_pedersen_h_is_valid_and_independent_of_g():
    assert R.on_curve(V.H) and V.H != R.BASE and V.H != R.IDENTITY
    assert R.decode(V.H.encode()) == V.H


def test_malformed_ristretto_encodings_rejected():
    bad = [
        b"",
        bytes(31),
        bytes(33),
        (R.P).to_bytes(32, "little"),            # s == p (non-canonical)
        (2**255 - 1).to_bytes(32, "little"),      # s >= p
        b"\xff" * 32,                              # high bit set
        (1).to_bytes(32, "little"),                # negative (odd) s
        (R.P - 2).to_bytes(32, "little"),          # negative s near p
    ]
    for data in bad:
        with pytest.raises(R.RistrettoError):
            R.decode(data)
    # non-square / invalid-point encodings: scan canonical even values deterministically
    rejected = 0
    for n in range(2, 400, 2):
        try:
            R.decode(n.to_bytes(32, "little"))
        except R.RistrettoError:
            rejected += 1
    assert rejected > 50  # roughly half of even candidates are not valid points


def test_valid_encoding_is_canonical_roundtrip():
    d = Drbg(b"canon")
    for _ in range(4):
        enc = R.BASE.mul(d.scalar()).encode()
        assert R.decode(enc).encode() == enc


def test_scalar_parsing_is_strict():
    with pytest.raises(R.RistrettoError):
        R.scalar_from_bytes(R.L.to_bytes(32, "little"))
    with pytest.raises(R.RistrettoError):
        R.scalar_from_bytes(bytes(31))
    assert R.scalar_from_bytes((R.L - 1).to_bytes(32, "little")) == R.L - 1


# ============================================================ policy semantics
def test_repeated_trustees_allowed_and_semantics():
    assert T.validate(REPEATED, ["a", "b"]) == ["a", "a", "b"]
    assert T.evaluate(REPEATED, {"a"}) and not T.evaluate(REPEATED, {"b"})
    assert not T.evaluate(SHARED, {"a"}) and T.evaluate(SHARED, {"a", "c"})
    assert not T.evaluate(SHARED, {"b", "c"})
    assert T.minimum_approvals(SHARED) == 2


def test_validation_rejects_unreferenced_member_and_foreign_leaf():
    with pytest.raises(T.PolicyError):
        T.validate(L_("a"), ["a", "b"])
    with pytest.raises(T.PolicyError):
        T.validate(AND(L_("a"), L_("zzz")), ["a"])


def test_tree_hash_is_structure_sensitive():
    assert T.tree_hash(NESTED) != T.tree_hash(OR(AND(L_("a"), L_("c")), AND(L_("b"), L_("d"))))
    assert T.tree_hash(AND(L_("a"), L_("b"))) != T.tree_hash(AND(L_("b"), L_("a")))
    assert T.tree_hash(THR(2, L_("a"), L_("b"), L_("c"))) != T.tree_hash(THR(3, L_("a"), L_("b"), L_("c")))


# ============================================================ VSS dealing
@pytest.mark.parametrize("tree", [NESTED, MIXED, REPEATED, SHARED])
def test_every_trustee_subset_matches_policy_semantics(tree):
    s, r, ct, shares, _ = deal(tree, b"subsets")
    trustees = T.trustees_of(tree)
    for k in range(len(trustees) + 1):
        for subset in itertools.combinations(trustees, k):
            held = trustee_shares(tree, shares, subset)
            if T.evaluate(tree, set(subset)):
                assert V.reconstruct_verified(ct, tree, held) == (s, r)
            else:
                with pytest.raises(V.VssError):
                    V.reconstruct_verified(ct, tree, held)


def test_all_leaf_shares_verify_and_root_opens():
    s, r, ct, shares, _ = deal(MIXED, b"verify")
    assert V.commit(s, r).encode() == ct.root
    assert all(V.verify_leaf_share(ct, MIXED, i, sh) for i, sh in shares.items())


def test_cross_branch_pair_cannot_reconstruct():
    _, _, ct, shares, _ = deal(NESTED, b"cross")
    with pytest.raises(V.VssError):
        V.reconstruct_verified(ct, NESTED, {0: shares[0], 2: shares[2]})


def test_repeated_trustee_single_holder_reconstructs():
    s, r, ct, shares, _ = deal(REPEATED, b"rep")
    assert V.reconstruct_verified(ct, REPEATED, trustee_shares(REPEATED, shares, ["a"])) == (s, r)


def test_tampered_share_is_detected():
    _, _, ct, shares, _ = deal(NESTED, b"tamper")
    y, yb = shares[1]
    assert not V.verify_leaf_share(ct, NESTED, 1, ((y + 1) % R.L, yb))
    with pytest.raises(V.VssError):
        V.reconstruct_verified(ct, NESTED, {0: shares[0], 1: ((y + 1) % R.L, yb)})


def test_commitment_tree_structure_attacks_rejected():
    _, _, ct, _, _ = deal(MIXED, b"struct")
    # wrong policy tree
    with pytest.raises(V.VssError):
        V.validate_structure(ct, NESTED)
    # drop a node
    clipped = V.CommitmentTree(ct.tree_hash, ct.root, {k: v for k, v in list(ct.nodes.items())[:-1]})
    with pytest.raises(V.VssError):
        V.validate_structure(clipped, MIXED)
    # malformed point
    path = next(iter(ct.nodes))
    bad = V.CommitmentTree(ct.tree_hash, ct.root, {**ct.nodes, path: [b"\xff" * 32] + ct.nodes[path][1:]})
    with pytest.raises(V.VssError):
        V.validate_structure(bad, MIXED)
    # wrong point count
    short = V.CommitmentTree(ct.tree_hash, ct.root, {**ct.nodes, path: ct.nodes[path][:-1]})
    with pytest.raises(V.VssError):
        V.validate_structure(short, MIXED)
    # malformed root
    with pytest.raises(V.VssError):
        V.validate_structure(V.CommitmentTree(ct.tree_hash, b"\x01" + bytes(31), ct.nodes), MIXED)


def test_commitment_tree_json_roundtrip_and_digest_separation():
    _, _, ct, _, _ = deal(MIXED, b"json")
    assert V.CommitmentTree.from_json(ct.to_json()).digest() == ct.digest()
    assert ct.digest() != ct.tree_hash  # cryptographic state hash != logical policy hash


# ============================================================ refresh
def refresh(tree, ct, shares, seeds):
    contribs = []
    for seed in seeds:
        d = Drbg(seed)
        contribs.append(V.refresh_contribution(tree, d.scalar))
    for c, _ in contribs:
        V.verify_refresh_contribution(c, tree)
    new_ct = V.combine([ct] + [c for c, _ in contribs], tree)
    new_shares = shares
    for _, sub in contribs:
        new_shares = V.add_shares(new_shares, sub)
    return new_ct, new_shares, contribs


def test_refresh_keeps_secret_and_root_and_verifies():
    s, r, ct, shares, _ = deal(NESTED, b"rf1")
    new_ct, new_shares, _ = refresh(NESTED, ct, shares, [b"c1", b"c2"])
    assert new_ct.root == ct.root
    assert new_ct.digest() != ct.digest()
    assert all(V.verify_leaf_share(new_ct, NESTED, i, new_shares[i]) for i in new_shares)
    assert V.reconstruct_verified(new_ct, NESTED, {0: new_shares[0], 1: new_shares[1]}) == (s, r)


def test_old_and_new_epoch_shares_cannot_be_mixed():
    s, r, ct, shares, _ = deal(NESTED, b"mix")
    new_ct, new_shares, _ = refresh(NESTED, ct, shares, [b"c1", b"c2"])
    mixed = {0: shares[0], 1: new_shares[1]}
    assert V.reconstruct(NESTED, mixed) != (s, r)  # interpolates to garbage
    with pytest.raises(V.VssError):
        V.reconstruct_verified(new_ct, NESTED, mixed)  # and verification rejects it
    with pytest.raises(V.VssError):
        V.reconstruct_verified(ct, NESTED, mixed)
    # a same-epoch old set still works against the OLD commitments
    assert V.reconstruct_verified(ct, NESTED, {0: shares[0], 1: shares[1]}) == (s, r)


def test_or_policy_refresh_limitation_immune_leaves_unchanged():
    tree = OR(L_("a"), AND(L_("b"), L_("c")))
    s, r, ct, shares, _ = deal(tree, b"orlim")
    assert T.refresh_immune_leaves(tree) == [0]
    assert T.singleton_qualified_trustees(tree) == ["a"]
    new_ct, new_shares, _ = refresh(tree, ct, shares, [b"c1", b"c2"])
    assert new_shares[0] == shares[0] == (s, r)  # trustee "a" still holds the secret itself
    assert new_shares[1] != shares[1] and new_shares[2] != shares[2]
    # so a normal refresh cannot revoke "a": their pre-refresh share still opens everything
    assert V.verify_leaf_share(new_ct, tree, 0, shares[0])


def test_repeated_trustee_not_immune_but_still_singleton_qualified():
    # THRESHOLD(2,[a,a,b]): refresh re-randomises a's shares, yet "a" alone still rebuilds s.
    assert T.refresh_immune_leaves(REPEATED) == []
    assert T.singleton_qualified_trustees(REPEATED) == ["a"]
    assessment = T.assess_revocation(REPEATED, "a")
    assert assessment["rekey_required"] and not assessment["cryptographically_revoked_without_rekey"]


def test_malicious_contributions_rejected():
    s, r, ct, shares, _ = deal(NESTED, b"mal")
    # non-zero root
    d = Drbg(b"evil")
    bad_ct, _ = V.deal(NESTED, 5, 7, d.scalar)
    with pytest.raises(V.VssError):
        V.verify_refresh_contribution(bad_ct, NESTED)
    # wrong shape
    other, _ = V.deal(AND(L_("a"), L_("b")), 0, 0, Drbg(b"o").scalar)
    with pytest.raises(V.VssError):
        V.verify_refresh_contribution(other, NESTED)
    # inconsistent sub-share
    good_ct, sub = V.refresh_contribution(NESTED, Drbg(b"honest").scalar)
    V.verify_refresh_contribution(good_ct, NESTED)
    y, yb = sub[2]
    assert not V.verify_leaf_share(good_ct, NESTED, 2, ((y + 1) % R.L, yb))
    # contribution committed to a secret-shifting root (would change s) is rejected
    shifted, _ = V.deal(NESTED, 1, 0, Drbg(b"shift").scalar)
    with pytest.raises(V.VssError):
        V.verify_refresh_contribution(shifted, NESTED)


def test_contributor_collusion_assumption_all_corrupt_contributors_leak():
    """If EVERY contributor is corrupt, they know the deltas and recover old shares
    from new ones - why A2 demands a qualified (hence partly honest) contributor set."""
    s, r, ct, shares, _ = deal(NESTED, b"leak")
    _, new_shares, contribs = refresh(NESTED, ct, shares, [b"adv"])
    delta = contribs[0][1]
    for leaf in shares:
        y, yb = new_shares[leaf]
        dy, dyb = delta[leaf]
        assert ((y - dy) % R.L, (yb - dyb) % R.L) == shares[leaf]
    # with one honest, unknown contribution the adversary's guess is wrong
    _, new2, _ = refresh(NESTED, ct, shares, [b"adv", b"honest"])
    y, yb = new2[0]
    dy, dyb = delta[0]
    assert ((y - dy) % R.L, (yb - dyb) % R.L) != shares[0]


def test_refresh_quorum_must_be_qualified():
    assert not T.refresh_quorum_ok(NESTED, {"a", "c"})
    assert not T.refresh_quorum_ok(NESTED, {"a"})
    assert T.refresh_quorum_ok(NESTED, {"a", "b"})
    assert T.refresh_quorum_ok(MIXED, {"d", "e"})


# ============================================================ redistribution
def test_redistribution_to_new_tree_without_reconstruction():
    old_tree = NESTED
    s, r, old_ct, old_shares, _ = deal(old_tree, b"rd-old")
    new_tree = AND(L_("a"), L_("e"), L_("f"))  # b,c,d removed; e,f added; a retained
    dealer_leaves = [0, 1]  # a & b form a qualified old set
    sel = V.selection(old_tree, set(dealer_leaves))
    dealings = []
    for leaf in dealer_leaves:
        d = Drbg(b"deal%d" % leaf)
        dealings.append(
            V.redistribution_deal(old_tree, old_ct, leaf, old_shares[leaf], sel[leaf], new_tree, d.scalar)
        )
    new_ct, subshares = V.finish_redistribution(old_tree, old_ct, dealer_leaves, new_tree, dealings)
    assert new_ct.root == old_ct.root
    new_shares = {i: ((subshares[0][i][0] + subshares[1][i][0]) % R.L, (subshares[0][i][1] + subshares[1][i][1]) % R.L)
                  for i in subshares[0]}
    assert all(V.verify_leaf_share(new_ct, new_tree, i, new_shares[i]) for i in new_shares)
    assert V.reconstruct_verified(new_ct, new_tree, new_shares) == (s, r)
    with pytest.raises(V.VssError):  # not all new leaves present
        V.reconstruct_verified(new_ct, new_tree, {0: new_shares[0], 1: new_shares[1]})
    # R3: every distinct leaf holder of the new tree must acknowledge, retained "a" included
    assert T.required_ack_trustees(new_tree) == ["a", "e", "f"]


def test_redistribution_with_repeated_trustees_in_new_tree():
    s, r, old_ct, old_shares, _ = deal(NESTED, b"rd2")
    new_tree = OR(AND(L_("x"), L_("y")), AND(L_("x"), L_("z")))
    sel = V.selection(NESTED, {2, 3})
    dealings = [
        V.redistribution_deal(NESTED, old_ct, leaf, old_shares[leaf], sel[leaf], new_tree, Drbg(b"r%d" % leaf).scalar)
        for leaf in (2, 3)
    ]
    new_ct, subs = V.finish_redistribution(NESTED, old_ct, [2, 3], new_tree, dealings)
    new_shares = {i: ((subs[0][i][0] + subs[1][i][0]) % R.L, (subs[0][i][1] + subs[1][i][1]) % R.L) for i in subs[0]}
    held = trustee_shares(new_tree, new_shares, ["x", "z"])
    assert V.reconstruct_verified(new_ct, new_tree, held) == (s, r)
    with pytest.raises(V.VssError):
        V.reconstruct_verified(new_ct, new_tree, trustee_shares(new_tree, new_shares, ["y", "z"]))


def test_redistribution_dealer_deviation_rejected():
    s, r, old_ct, old_shares, _ = deal(NESTED, b"rd3")
    new_tree = AND(L_("a"), L_("e"))
    sel = V.selection(NESTED, {0, 1})
    good = V.redistribution_deal(NESTED, old_ct, 0, old_shares[0], sel[0], new_tree, Drbg(b"g0").scalar)
    # dealer 1 cheats: deals a different value than lambda*y
    evil = V.deal(new_tree, 12345, 678, Drbg(b"evil").scalar)
    with pytest.raises(V.VssError):
        V.finish_redistribution(NESTED, old_ct, [0, 1], new_tree, [good, evil])
    # a cross-branch dealer set is not qualified
    with pytest.raises(V.VssError):
        V.finish_redistribution(NESTED, old_ct, [0, 2], new_tree, [good, good])
    # dealing with a wrong old share is refused locally
    with pytest.raises(V.VssError):
        V.redistribution_deal(NESTED, old_ct, 0, ((old_shares[0][0] + 1) % R.L, old_shares[0][1]), sel[0], new_tree, Drbg(b"x").scalar)


def test_singleton_revocation_and_blocked_cases():
    a = T.assess_revocation(OR(L_("a"), L_("b")), "a")
    assert a["singleton_qualified"] and a["rekey_required"]
    assert a["highest_state_without_rekey"] == "REDISTRIBUTED"
    blocked = T.assess_revocation(AND(L_("x"), L_("y")), "x")
    assert blocked["blocked"] and not blocked["can_redistribute"]
    assert blocked["highest_state_without_rekey"] == "CONTRACT_REVOKED"
    hostile = T.assess_revocation(NESTED, "a", hostile=True)
    assert hostile["rekey_required"] and not hostile["singleton_qualified"]


def test_revoked_trustee_old_share_survives_redistribution_until_rekey():
    s, r, old_ct, old_shares, _ = deal(NESTED, b"rv")
    # redistribute away from "b": old set {a,b} still reconstructs against the OLD commitments
    assert V.reconstruct_verified(old_ct, NESTED, {0: old_shares[0], 1: old_shares[1]}) == (s, r)
    # RE-KEY: fresh secret under the same tree -> old shares no longer open the new root
    d = Drbg(b"rekey")
    s2, r2 = d.scalar(), d.scalar()
    new_ct, new_shares = V.deal(NESTED, s2, r2, d.scalar)
    assert s2 != s and new_ct.root != old_ct.root
    assert not V.verify_leaf_share(new_ct, NESTED, 0, old_shares[0])  # cross-generation replay fails
    with pytest.raises(V.VssError):
        V.reconstruct_verified(new_ct, NESTED, {0: old_shares[0], 1: old_shares[1]})


# ============================================================ proof of knowledge
def test_pok_accepts_valid_and_rejects_forgeries():
    s, r, ct, shares, _ = deal(NESTED, b"pok")
    E = V.leaf_commitments(ct, NESTED)
    ctx = C.encode("drill", "asset-1", 1, 3, b"nonce")
    proof = V.pok_prove(E[1], shares[1], ctx, Drbg(b"pk").scalar)
    assert V.pok_verify(E[1], proof, ctx)
    assert not V.pok_verify(E[1], proof, C.encode("drill", "asset-1", 1, 4, b"nonce"))  # context bound
    assert not V.pok_verify(E[2], proof, ctx)  # wrong statement
    tampered = bytearray(proof)
    tampered[40] ^= 1
    assert not V.pok_verify(E[1], bytes(tampered), ctx)
    assert not V.pok_verify(E[1], proof[:-1], ctx)
    # a prover without a valid opening cannot succeed
    fake = V.pok_prove(E[1], ((shares[1][0] + 1) % R.L, shares[1][1]), ctx, Drbg(b"pk").scalar)
    assert not V.pok_verify(E[1], fake, ctx)


# ============================================================ HPKE and envelopes
def test_hpke_matches_rfc9180_a11():
    sk_e = bytes.fromhex("52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736")
    pk_r = bytes.fromhex("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d")
    info = bytes.fromhex("4f6465206f6e2061204772656369616e2055726e")
    enc, ct = hpke.seal(pk_r, info, bytes.fromhex("436f756e742d30"), b"Beauty is truth, truth beauty", sk_e, hpke.AEAD_AES128)
    assert enc.hex() == "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431"
    assert ct.hex() == "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a"


def test_hpke_interoperates_with_cryptography_library():
    from cryptography.hazmat.primitives import hpke as lib
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

    sk = os.urandom(32)
    pk = hpke.public_key(sk)
    suite = lib.Suite(lib.KEM.X25519, lib.KDF.HKDF_SHA256, lib.AEAD.AES_256_GCM)
    enc, ct = hpke.seal(pk, b"info", b"", b"hello")
    assert suite.decrypt(enc + ct, X25519PrivateKey.from_private_bytes(sk), b"info") == b"hello"
    blob = suite.encrypt(b"world", X25519PublicKey.from_public_bytes(pk), b"info")
    assert hpke.open_(sk, blob[:32], b"info", b"", blob[32:]) == b"world"


def make_ctx(pk, **over):
    base = dict(
        chain_id=31337, contract_address="0x5FbDB2315678afecb367f032d93F642f64180aa3",
        asset_id="asset-1", policy_id="policy-1", governance_version=2,
        membership_hash=hashlib.sha256(b"members").digest(), key_generation=1, epoch=3,
        trustee_id="alice", recipient_public_key=pk,
    )
    base.update(over)
    return K.EnvelopeContext(**base)


def test_envelope_roundtrip_and_bundle_encoding():
    sk = os.urandom(32)
    ctx = make_ctx(hpke.public_key(sk))
    shares = {0: (5, 6), 3: (R.L - 1, 9)}
    enc, ct = K.seal_envelope(ctx, shares)
    assert K.open_envelope(ctx, sk, enc, ct) == shares


@pytest.mark.parametrize("field,value", [
    ("chain_id", 1), ("contract_address", "0x0000000000000000000000000000000000000001"),
    ("asset_id", "asset-2"), ("policy_id", "policy-2"), ("governance_version", 3),
    ("membership_hash", bytes(32)), ("key_generation", 2), ("epoch", 4),
    ("trustee_id", "bob"), ("envelope_type", "other"),
])
def test_hpke_context_substitution_is_rejected(field, value):
    sk = os.urandom(32)
    ctx = make_ctx(hpke.public_key(sk))
    enc, ct = K.seal_envelope(ctx, {0: (1, 2)})
    forged = make_ctx(hpke.public_key(sk), **{field: value})
    with pytest.raises(hpke.HpkeError):
        K.open_envelope(forged, sk, enc, ct)


def test_envelope_other_attacks_rejected():
    sk, other = os.urandom(32), os.urandom(32)
    ctx = make_ctx(hpke.public_key(sk))
    enc, ct = K.seal_envelope(ctx, {0: (1, 2)})
    with pytest.raises(hpke.HpkeError):
        K.open_envelope(ctx, other, enc, ct)  # wrong recipient key
    with pytest.raises(hpke.HpkeError):
        K.open_envelope(ctx, sk, hpke.public_key(os.urandom(32)), ct)  # swapped enc
    flipped = bytearray(ct)
    flipped[0] ^= 1
    with pytest.raises(hpke.HpkeError):
        K.open_envelope(ctx, sk, enc, bytes(flipped))
    # recipient-key substitution in context
    with pytest.raises(hpke.HpkeError):
        K.open_envelope(make_ctx(hpke.public_key(other)), sk, enc, ct)


def test_share_bundle_malformed_inputs_rejected():
    good = K.encode_share_bundle({1: (2, 3)})
    for bad in [good[:-1], good + b"\x00", b"", b"\x00\x00\x00\x01\x00"]:
        with pytest.raises(ValueError):
            K.decode_share_bundle(bad)
    dup = C.encode(2, C.encode(1, R.scalar_to_bytes(1), R.scalar_to_bytes(1)), C.encode(1, R.scalar_to_bytes(2), R.scalar_to_bytes(2)))
    with pytest.raises(ValueError):
        K.decode_share_bundle(dup)
    noncanon = C.encode(1, C.encode(0, R.L.to_bytes(32, "little"), bytes(32)))
    with pytest.raises(R.RistrettoError):
        K.decode_share_bundle(noncanon)


# ============================================================ DEK / KCV
def test_dek_and_kcv_are_context_bound():
    s = Drbg(b"dek").scalar()
    salt = bytes(range(32))
    base = K.derive_dek(s, salt, "asset-1", "policy-1", 1)
    assert base == K.derive_dek(s, salt, "asset-1", "policy-1", 1)
    for variant in [K.derive_dek(s, salt, "asset-2", "policy-1", 1), K.derive_dek(s, salt, "asset-1", "policy-2", 1),
                    K.derive_dek(s, salt, "asset-1", "policy-1", 2), K.derive_dek(s, bytes(32), "asset-1", "policy-1", 1)]:
        assert variant != base
    kcv = K.derive_kcv(s, "asset-1", "policy-1", 1)
    assert kcv != K.derive_kcv(s, "asset-1", "policy-1", 2)  # cross-generation replay
    assert kcv != K.derive_kcv(s, "asset-2", "policy-1", 1)
    assert kcv != base
    with pytest.raises(ValueError):
        K.derive_dek(s, b"short", "a", "p", 1)


def test_canonical_encoding_is_unambiguous():
    assert C.encode("ab", "c") != C.encode("a", "bc")
    assert C.encode(1) != C.encode("1")
    with pytest.raises(TypeError):
        C.encode(True)


def test_drbg_is_deterministic():
    assert Drbg(b"x").scalar() == Drbg(b"x").scalar() != Drbg(b"y").scalar()
