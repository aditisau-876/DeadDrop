"""Pedersen verifiable secret sharing over a policy tree (ristretto255).

Sharing is the Benaloh-Leichter recursive construction:
    LEAF       gets the node value (value, blinding)
    t-of-n     (AND: t=n, THRESHOLD: t) Shamir over Z_L, child i = f(i), i = 1..n
    t == 1     (OR, single child) replication - no polynomial, no commitments
Every node value is a *pair* of scalars (v, b) committed as v*G + b*H.

Public commitment tree: for every operator node with t >= 2 (DFS preorder) the
points C_1..C_{t-1} (C_0 is inherited from the parent).  The expected commitment
of child i is  E_i = C_0 + sum_j i^j * C_j , and the root C_0 is C_root = s*G + r*H.

Randomness is injected (``rng() -> scalar``) so test vectors are deterministic;
production passes a CSPRNG-backed source.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Mapping

from . import canonical as C
from . import policy_tree as T
from . import ristretto255 as R

G = R.BASE
H = R.derive_generator_h()
L = R.L

Rng = Callable[[], int]
Share = tuple[int, int]  # (value, blinding)


class VssError(ValueError):
    pass


def commit(v: int, b: int) -> R.Point:
    return G.mul(v) + H.mul(b)


@dataclass
class CommitmentTree:
    tree_hash: bytes
    root: bytes  # encoded C_root
    nodes: dict[tuple[int, ...], list[bytes]] = field(default_factory=dict)

    def to_json(self) -> dict:
        return {
            "tree_hash": self.tree_hash.hex(),
            "root": self.root.hex(),
            "nodes": [
                {"path": list(p), "points": [x.hex() for x in pts]}
                for p, pts in sorted(self.nodes.items())
            ],
        }

    @staticmethod
    def from_json(d: Mapping) -> "CommitmentTree":
        return CommitmentTree(
            bytes.fromhex(d["tree_hash"]),
            bytes.fromhex(d["root"]),
            {tuple(n["path"]): [bytes.fromhex(x) for x in n["points"]] for n in d["nodes"]},
        )

    def digest(self) -> bytes:
        """Cryptographic state hash (distinct from the logical tree hash)."""
        parts: list[bytes | str | int] = ["DeadDrop/v2/commitment-tree", self.tree_hash, self.root]
        for path in sorted(self.nodes):
            parts.append(C.encode(*[C.u64(i) for i in path]))
            parts.append(C.encode(*self.nodes[path]))
        return C.sha256(C.encode(*parts))


def _operators(tree: T.Node) -> list[tuple[tuple[int, ...], T.Node]]:
    out: list[tuple[tuple[int, ...], T.Node]] = []

    def walk(node: T.Node, path: tuple[int, ...]) -> None:
        if node["type"] == "LEAF":
            return
        out.append((path, node))
        for i, c in enumerate(node["children"]):
            walk(c, path + (i,))

    walk(tree, ())
    return out


def _polynomial_nodes(tree: T.Node) -> dict[tuple[int, ...], int]:
    return {p: T.requirement(n) for p, n in _operators(tree) if T.requirement(n) >= 2}


# ---------------------------------------------------------------- dealing
def deal(tree: T.Node, secret: int, blinding: int, rng: Rng) -> tuple[CommitmentTree, dict[int, Share]]:
    """Deal ``(secret, blinding)`` along ``tree``.

    RNG order (normative): DFS preorder over operator nodes with t >= 2; at each
    draw a_1..a_{t-1} then b_1..b_{t-1}.
    """
    T.validate(tree)
    secret %= L
    blinding %= L
    shares: dict[int, Share] = {}
    nodes: dict[tuple[int, ...], list[bytes]] = {}
    counter = [0]

    def walk(node: T.Node, path: tuple[int, ...], v: int, b: int) -> None:
        if node["type"] == "LEAF":
            shares[counter[0]] = (v, b)
            counter[0] += 1
            return
        t = T.requirement(node)
        children = node["children"]
        if t == 1:
            for i, child in enumerate(children):
                walk(child, path + (i,), v, b)
            return
        a = [rng() % L for _ in range(t - 1)]
        bb = [rng() % L for _ in range(t - 1)]
        nodes[path] = [commit(a[j], bb[j]).encode() for j in range(t - 1)]
        for i, child in enumerate(children):
            x = i + 1
            fv, fb, power = v, b, 1
            for j in range(t - 1):
                power = power * x % L
                fv = (fv + a[j] * power) % L
                fb = (fb + bb[j] * power) % L
            walk(child, path + (i,), fv, fb)

    walk(tree, (), secret, blinding)
    return CommitmentTree(T.tree_hash(tree), commit(secret, blinding).encode(), nodes), shares


# ------------------------------------------------------------ verification
def validate_structure(ct: CommitmentTree, tree: T.Node) -> None:
    """Strict public validation: hash, node set, point counts and every encoding."""
    if ct.tree_hash != T.tree_hash(tree):
        raise VssError("Commitment tree was created for a different policy tree.")
    expected = _polynomial_nodes(tree)
    if set(ct.nodes) != set(expected):
        raise VssError("Commitment tree nodes do not match the policy tree.")
    try:
        R.decode(ct.root)
        for path, t in expected.items():
            pts = ct.nodes[path]
            if len(pts) != t - 1:
                raise VssError("Wrong number of coefficient commitments.")
            for enc in pts:
                R.decode(enc)
    except R.RistrettoError as exc:
        raise VssError(f"Malformed ristretto255 point: {exc}") from exc


def leaf_commitments(ct: CommitmentTree, tree: T.Node) -> dict[int, R.Point]:
    """Expected commitment E_leaf for every leaf, derived from public data only."""
    validate_structure(ct, tree)
    out: dict[int, R.Point] = {}
    counter = [0]

    def walk(node: T.Node, path: tuple[int, ...], c0: R.Point) -> None:
        if node["type"] == "LEAF":
            out[counter[0]] = c0
            counter[0] += 1
            return
        t = T.requirement(node)
        if t == 1:
            for i, child in enumerate(node["children"]):
                walk(child, path + (i,), c0)
            return
        pts = [R.decode(e) for e in ct.nodes[path]]
        for i, child in enumerate(node["children"]):
            x = i + 1
            e, power = c0, 1
            for j in range(t - 1):
                power = power * x % L
                e = e + pts[j].mul(power)
            walk(child, path + (i,), e)

    walk(tree, (), R.decode(ct.root))
    return out


def verify_leaf_share(ct: CommitmentTree, tree: T.Node, leaf_index: int, share: Share) -> bool:
    expected = leaf_commitments(ct, tree)
    if leaf_index not in expected:
        return False
    y, yb = share
    if not (0 <= y < L and 0 <= yb < L):
        return False
    return commit(y, yb) == expected[leaf_index]


# ---------------------------------------------------------- reconstruction
def _lagrange_at_zero(xs: list[int]) -> list[int]:
    coefs = []
    for k, xk in enumerate(xs):
        num, den = 1, 1
        for m, xm in enumerate(xs):
            if m != k:
                num = num * xm % L
                den = den * (xm - xk) % L
        coefs.append(num * pow(den, L - 2, L) % L)
    return coefs


def selection(tree: T.Node, available: set[int]) -> dict[int, int] | None:
    """Pick a qualified leaf set among ``available`` and return {leaf: lambda}.

    s = sum(lambda_leaf * y_leaf) and r = sum(lambda_leaf * y'_leaf) for the shares of
    those leaves.  Deterministic: the first t satisfiable children are chosen.
    """
    counter = [0]

    def walk(node: T.Node) -> dict[int, int] | None:
        if node["type"] == "LEAF":
            idx = counter[0]
            counter[0] += 1
            return {idx: 1} if idx in available else None
        t = T.requirement(node)
        results: list[tuple[int, dict[int, int]]] = []
        for i, child in enumerate(node["children"]):
            r = walk(child)  # always advances the leaf counter
            if r is not None and len(results) < t:
                results.append((i + 1, r))
        if len(results) < t:
            return None
        if t == 1:
            return results[0][1]
        coefs = _lagrange_at_zero([x for x, _ in results])
        merged: dict[int, int] = {}
        for (x, sub), mu in zip(results, coefs):
            for leaf, c in sub.items():
                merged[leaf] = c * mu % L
        return merged

    return walk(tree)


def reconstruct(tree: T.Node, shares: Mapping[int, Share]) -> Share:
    """Recover (s, r) from leaf shares; raises if the leaf set is not qualified."""
    sel = selection(tree, set(shares))
    if sel is None:
        raise VssError("The supplied shares do not satisfy the policy.")
    s = sum(c * shares[i][0] for i, c in sel.items()) % L
    r = sum(c * shares[i][1] for i, c in sel.items()) % L
    return s, r


def reconstruct_verified(
    ct: CommitmentTree, tree: T.Node, shares: Mapping[int, Share]
) -> Share:
    """Verify every share against the public commitments, then reconstruct and
    require the result to open C_root.  Nothing is skipped."""
    expected = leaf_commitments(ct, tree)
    bad = [i for i, (y, yb) in shares.items() if i not in expected or commit(y, yb) != expected[i]]
    if bad:
        raise VssError(f"Share verification failed for leaves {sorted(bad)}.")
    s, r = reconstruct(tree, shares)
    if commit(s, r).encode() != ct.root:
        raise VssError("Reconstructed secret does not open the root commitment.")
    return s, r


# ----------------------------------------------------- combine (refresh/redist)
def combine(cts: list[CommitmentTree], tree: T.Node) -> CommitmentTree:
    """Pointwise sum of commitment trees dealt on the same policy tree."""
    if not cts:
        raise VssError("Nothing to combine.")
    for ct in cts:
        validate_structure(ct, tree)
    root = R.IDENTITY
    for ct in cts:
        root = root + R.decode(ct.root)
    nodes: dict[tuple[int, ...], list[bytes]] = {}
    for path in cts[0].nodes:
        acc = [R.IDENTITY] * len(cts[0].nodes[path])
        for ct in cts:
            acc = [a + R.decode(e) for a, e in zip(acc, ct.nodes[path])]
        nodes[path] = [a.encode() for a in acc]
    return CommitmentTree(cts[0].tree_hash, root.encode(), nodes)


def add_shares(a: Mapping[int, Share], b: Mapping[int, Share]) -> dict[int, Share]:
    if set(a) != set(b):
        raise VssError("Share sets cover different leaves.")
    return {i: ((a[i][0] + b[i][0]) % L, (a[i][1] + b[i][1]) % L) for i in a}


# ------------------------------------------------------------------ refresh
def refresh_contribution(tree: T.Node, rng: Rng) -> tuple[CommitmentTree, dict[int, Share]]:
    """A zero-sharing: ordinary dealing with root value (0, 0), so C_root = identity."""
    return deal(tree, 0, 0, rng)


def verify_refresh_contribution(ct: CommitmentTree, tree: T.Node) -> None:
    validate_structure(ct, tree)
    if R.decode(ct.root) != R.IDENTITY:
        raise VssError("Refresh contribution does not commit to zero.")


# ------------------------------------------------------------ redistribution
def redistribution_deal(
    old_tree: T.Node,
    old_ct: CommitmentTree,
    leaf_index: int,
    old_share: Share,
    coefficient: int,
    new_tree: T.Node,
    rng: Rng,
) -> tuple[CommitmentTree, dict[int, Share]]:
    """Old leaf ``leaf_index`` deals its term lambda*(y, y') over the NEW tree."""
    if not verify_leaf_share(old_ct, old_tree, leaf_index, old_share):
        raise VssError("The dealer's own old share does not verify.")
    y, yb = old_share
    return deal(new_tree, coefficient * y % L, coefficient * yb % L, rng)


def verify_redistribution_dealing(
    old_tree: T.Node,
    old_ct: CommitmentTree,
    leaf_index: int,
    coefficient: int,
    new_tree: T.Node,
    dealing: CommitmentTree,
) -> None:
    """Public check: the dealing's root must equal lambda * E_old_leaf."""
    validate_structure(dealing, new_tree)
    expected = leaf_commitments(old_ct, old_tree)[leaf_index].mul(coefficient)
    if R.decode(dealing.root) != expected:
        raise VssError("Dealer committed to a value other than its old share term.")


def finish_redistribution(
    old_tree: T.Node,
    old_ct: CommitmentTree,
    dealer_leaves: list[int],
    new_tree: T.Node,
    dealings: list[tuple[CommitmentTree, dict[int, Share]]],
) -> tuple[CommitmentTree, list[dict[int, Share]]]:
    """Combine dealings; the combined root must equal the unchanged C_root."""
    sel = selection(old_tree, set(dealer_leaves))
    if sel is None or set(sel) != set(dealer_leaves):
        raise VssError("Dealer set is not a minimal qualified selection.")
    for leaf, (ct, _) in zip(dealer_leaves, dealings):
        verify_redistribution_dealing(old_tree, old_ct, leaf, sel[leaf], new_tree, ct)
    new_ct = combine([d[0] for d in dealings], new_tree)
    if new_ct.root != old_ct.root:
        raise VssError("Redistributed root does not equal the original root commitment.")
    return new_ct, [d[1] for d in dealings]


# ------------------------------------------------------ proof of knowledge
def _challenge(ctx: bytes, E: bytes, T_: bytes) -> int:
    import hashlib

    digest = hashlib.sha512(C.encode("DeadDrop/v2/pok", ctx, E, T_)).digest()
    return R.scalar_from_wide(digest)


def pok_prove(E: R.Point, share: Share, ctx: bytes, rng: Rng) -> bytes:
    """Sigma proof of knowledge of an opening (y, y') of E = yG + y'H."""
    y, yb = share
    a, b = rng() % L, rng() % L
    T_ = commit(a, b)
    c = _challenge(ctx, E.encode(), T_.encode())
    z1, z2 = (a + c * y) % L, (b + c * yb) % L
    return T_.encode() + R.scalar_to_bytes(z1) + R.scalar_to_bytes(z2)


def pok_verify(E: R.Point, proof: bytes, ctx: bytes) -> bool:
    if len(proof) != 96:
        return False
    try:
        T_ = R.decode(proof[:32])
        z1 = R.scalar_from_bytes(proof[32:64])
        z2 = R.scalar_from_bytes(proof[64:96])
    except R.RistrettoError:
        return False
    c = _challenge(ctx, E.encode(), T_.encode())
    return commit(z1, z2) == T_ + E.mul(c)
