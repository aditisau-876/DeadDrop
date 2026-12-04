"""Generate the shared Python/TypeScript test vectors for DeadDrop crypto v2.

    python backend/scripts/gen_v2_vectors.py            # rewrite test-vectors/v2/vectors.json
    python backend/scripts/gen_v2_vectors.py --check    # fail if the committed file differs

All randomness comes from the TEST-ONLY deterministic DRBG, so the output is
byte-for-byte reproducible.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.crypto.v2 import canonical as C  # noqa: E402
from app.crypto.v2 import hpke  # noqa: E402
from app.crypto.v2 import keys as K  # noqa: E402
from app.crypto.v2 import pedersen as V  # noqa: E402
from app.crypto.v2 import policy_tree as T  # noqa: E402
from app.crypto.v2 import ristretto255 as R  # noqa: E402
from app.crypto.v2.testing import Drbg  # noqa: E402

OUT = ROOT / "test-vectors" / "v2" / "vectors.json"


def L(t):
    return {"type": "LEAF", "trustee_id": t}


def AND(*c):
    return {"type": "AND", "children": list(c)}


def OR(*c):
    return {"type": "OR", "children": list(c)}


def THR(t, *c):
    return {"type": "THRESHOLD", "threshold": t, "children": list(c)}


TREES = {
    "nested": OR(AND(L("alice"), L("bob")), AND(L("carol"), L("dave"))),
    "mixed": OR(AND(L("a"), L("b")), THR(2, L("c"), L("d"), L("e"))),
    "repeated": THR(2, L("a"), L("a"), L("b")),
    "shared": OR(AND(L("a"), L("b")), AND(L("a"), L("c"))),
    "or_singleton": OR(L("a"), AND(L("b"), L("c"))),
}


def sc(k):
    return R.scalar_to_bytes(k).hex()


def share_json(shares):
    return {str(i): [sc(y), sc(yb)] for i, (y, yb) in sorted(shares.items())}


def build() -> dict:
    out: dict = {"version": "deaddrop-v2-vectors-1"}

    # ---- ristretto255 ----------------------------------------------------
    nonsq = []
    n = 2
    while len(nonsq) < 6:
        try:
            R.decode(n.to_bytes(32, "little"))
        except R.RistrettoError:
            nonsq.append(n.to_bytes(32, "little").hex())
        n += 2
    d = Drbg(b"vec/ristretto")
    out["ristretto"] = {
        "multiples": {str(k): R.BASE.mul(k).encode().hex() for k in range(0, 9)},
        "from_uniform": [
            {
                "input": x.hex(),
                "output": R.from_uniform_bytes(x).encode().hex(),
            }
            for x in (
                bytes.fromhex(
                    "5d1be09e3d0c82fc538112490e35701979d99e06ca3e2b5b54bffe8b4dc772c1"
                    "4d98b696a1bbfb5ca32c436cc61c16563790306c79eaca7705668b47dffe5bb6"
                ),
                hashlib.sha512(b"DeadDrop/v2/vector/from-uniform").digest(),
            )
        ],
        "generator_h": V.H.encode().hex(),
        "scalar_mul": [
            {"k": sc(k), "point": R.BASE.mul(k).encode().hex()}
            for k in (d.scalar() for _ in range(3))
        ],
        "invalid_encodings": [
            "",
            "00" * 31,
            "00" * 33,
            R.P.to_bytes(32, "little").hex(),
            "ff" * 32,
            (1).to_bytes(32, "little").hex(),
            (R.P - 2).to_bytes(32, "little").hex(),
        ]
        + nonsq,
    }

    # ---- canonical encoding ----------------------------------------------
    out["canonical"] = [
        {"parts": [["str", "ab"], ["str", "c"]], "encoded": C.encode("ab", "c").hex()},
        {"parts": [["str", "a"], ["str", "bc"]], "encoded": C.encode("a", "bc").hex()},
        {"parts": [["int", 7], ["hex", "00ff"], ["str", "é"]], "encoded": C.encode(7, bytes.fromhex("00ff"), "é").hex()},
    ]

    # ---- trees ------------------------------------------------------------
    out["trees"] = {}
    for name, tree in TREES.items():
        out["trees"][name] = {
            "tree": tree,
            "tree_hash": T.tree_hash(tree).hex(),
            "minimal_sets": sorted(sorted(s) for s in T.minimal_qualified_sets(tree)),
            "immune_leaves": T.refresh_immune_leaves(tree),
            "singleton_qualified": T.singleton_qualified_trustees(tree),
        }

    # ---- VSS dealing --------------------------------------------------------
    out["vss"] = {}
    for name in ("nested", "mixed", "repeated", "shared"):
        tree = TREES[name]
        dr = Drbg(b"vec/vss/" + name.encode())
        s, r = dr.scalar(), dr.scalar()
        ct, shares = V.deal(tree, s, r, dr.scalar)
        lc = V.leaf_commitments(ct, tree)
        out["vss"][name] = {
            "seed": (b"vec/vss/" + name.encode()).hex(),
            "secret": sc(s),
            "blinding": sc(r),
            "commitment_tree": ct.to_json(),
            "commitment_digest": ct.digest().hex(),
            "shares": share_json(shares),
            "leaf_commitments": {str(i): p.encode().hex() for i, p in sorted(lc.items())},
        }

    # ---- refresh -----------------------------------------------------------
    tree = TREES["nested"]
    dr = Drbg(b"vec/refresh/base")
    s, r = dr.scalar(), dr.scalar()
    ct, shares = V.deal(tree, s, r, dr.scalar)
    contribs = [V.refresh_contribution(tree, Drbg(sd).scalar) for sd in (b"vec/refresh/c1", b"vec/refresh/c2")]
    new_ct = V.combine([ct] + [c for c, _ in contribs], tree)
    new_shares = shares
    for _, sub in contribs:
        new_shares = V.add_shares(new_shares, sub)
    out["refresh"] = {
        "tree": "nested",
        "base_seed": b"vec/refresh/base".hex(),
        "contributor_seeds": [b"vec/refresh/c1".hex(), b"vec/refresh/c2".hex()],
        "contribution_roots": [c.root.hex() for c, _ in contribs],
        "new_commitment_tree": new_ct.to_json(),
        "new_commitment_digest": new_ct.digest().hex(),
        "new_shares": share_json(new_shares),
    }

    # ---- redistribution ------------------------------------------------------
    old_tree, new_tree = TREES["nested"], AND(L("a"), L("e"), L("f"))
    dr = Drbg(b"vec/redist/base")
    s, r = dr.scalar(), dr.scalar()
    old_ct, old_shares = V.deal(old_tree, s, r, dr.scalar)
    dealer_leaves = [0, 1]
    sel = V.selection(old_tree, set(dealer_leaves))
    dealings = [
        V.redistribution_deal(old_tree, old_ct, lf, old_shares[lf], sel[lf], new_tree, Drbg(b"vec/redist/d%d" % lf).scalar)
        for lf in dealer_leaves
    ]
    rd_ct, subs = V.finish_redistribution(old_tree, old_ct, dealer_leaves, new_tree, dealings)
    merged = subs[0]
    for sub in subs[1:]:
        merged = V.add_shares(merged, sub)
    out["redistribution"] = {
        "old_tree": "nested",
        "new_tree": new_tree,
        "base_seed": b"vec/redist/base".hex(),
        "dealer_leaves": dealer_leaves,
        "coefficients": {str(k): sc(v) for k, v in sorted(sel.items())},
        "dealer_seeds": [(b"vec/redist/d%d" % lf).hex() for lf in dealer_leaves],
        "new_commitment_tree": rd_ct.to_json(),
        "new_commitment_digest": rd_ct.digest().hex(),
        "new_shares": share_json(merged),
    }

    # ---- proof of knowledge -----------------------------------------------------
    tree = TREES["nested"]
    ctx = C.encode("drill", "asset-1", 1, 3, b"nonce")
    E = V.leaf_commitments(*[V.CommitmentTree.from_json(out["vss"]["nested"]["commitment_tree"]), tree])
    share = tuple(R.scalar_from_bytes(bytes.fromhex(x)) for x in out["vss"]["nested"]["shares"]["1"])
    proof = V.pok_prove(E[1], share, ctx, Drbg(b"vec/pok").scalar)
    out["pok"] = {
        "tree": "nested",
        "vss": "nested",
        "leaf": 1,
        "context": ctx.hex(),
        "rng_seed": b"vec/pok".hex(),
        "proof": proof.hex(),
    }

    # ---- DEK / KCV ---------------------------------------------------------------
    s = Drbg(b"vec/kdf").scalar()
    salt = bytes(range(32))
    out["kdf"] = {
        "secret": sc(s),
        "salt": salt.hex(),
        "asset_id": "asset-1",
        "policy_id": "policy-1",
        "key_generation": 1,
        "dek": K.derive_dek(s, salt, "asset-1", "policy-1", 1).hex(),
        "kcv": K.derive_kcv(s, "asset-1", "policy-1", 1).hex(),
        "kcv_generation_2": K.derive_kcv(s, "asset-1", "policy-1", 2).hex(),
    }

    # ---- HPKE (AES-256-GCM suite) ---------------------------------------------------
    sk_r = hashlib.sha256(b"vec/hpke/recipient").digest()
    sk_e = hashlib.sha256(b"vec/hpke/ephemeral").digest()
    info, aad, pt = b"vec-info", b"vec-aad", b"vector plaintext"
    enc, ct_ = hpke.seal(hpke.public_key(sk_r), info, aad, pt, sk_e)
    out["hpke"] = {
        "recipient_sk": sk_r.hex(),
        "recipient_pk": hpke.public_key(sk_r).hex(),
        "ephemeral_sk": sk_e.hex(),
        "info": info.hex(),
        "aad": aad.hex(),
        "plaintext": pt.hex(),
        "enc": enc.hex(),
        "ciphertext": ct_.hex(),
    }

    # ---- context-bound envelope --------------------------------------------------------
    ctx_fields = dict(
        chain_id=31337,
        contract_address="0x5FbDB2315678afecb367f032d93F642f64180aa3",
        asset_id="asset-1",
        policy_id="policy-1",
        governance_version=2,
        membership_hash=hashlib.sha256(b"members").digest(),
        key_generation=1,
        epoch=3,
        trustee_id="alice",
        recipient_public_key=hpke.public_key(sk_r),
    )
    ectx = K.EnvelopeContext(**ctx_fields)
    bundle = {0: (5, 6), 3: (R.L - 1, 9)}
    enc2, ct2 = K.seal_envelope(ectx, bundle, sk_e)
    out["envelope"] = {
        "context": {
            **{k: v for k, v in ctx_fields.items() if k not in ("membership_hash", "recipient_public_key")},
            "membership_hash": ctx_fields["membership_hash"].hex(),
            "recipient_public_key": ctx_fields["recipient_public_key"].hex(),
        },
        "info": K.build_info(ectx).hex(),
        "aad": K.build_aad(ectx).hex(),
        "recipient_sk": sk_r.hex(),
        "ephemeral_sk": sk_e.hex(),
        "bundle": {str(i): [sc(a), sc(b)] for i, (a, b) in bundle.items()},
        "bundle_encoded": K.encode_share_bundle(bundle).hex(),
        "enc": enc2.hex(),
        "ciphertext": ct2.hex(),
    }
    return out


def main() -> int:
    text = json.dumps(build(), indent=1, sort_keys=True) + "\n"
    if "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text() != text:
            print("vectors are out of date")
            return 1
        print("vectors up to date")
        return 0
    OUT.write_text(text)
    print(f"wrote {OUT} ({len(text)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
