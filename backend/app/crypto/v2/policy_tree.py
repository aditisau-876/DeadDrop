"""Policy trees for DeadDrop v2.

A policy is a monotone Boolean formula over *trustee approval propositions*.
A trustee may appear in any number of leaves.  A leaf is satisfied iff its
trustee approved (a trustee approves once, however many leaves it holds), so
THRESHOLD(2,[A,A,B]) is satisfied by A alone - which is exactly what the
secret sharing realises, because A holds both leaf shares.

Node forms:
    {"type": "LEAF", "trustee_id": str}
    {"type": "AND" | "OR", "children": [...]}
    {"type": "THRESHOLD", "threshold": int, "children": [...]}
"""
from __future__ import annotations

from itertools import combinations
from typing import Any, Iterable, Mapping

from . import canonical as C

MAX_TRUSTEES = 32
MAX_LEAVES = 64
MAX_DEPTH = 12
MAX_CHILDREN = 20
MAX_MINIMAL_SETS = 20000

Node = Mapping[str, Any]


class PolicyError(ValueError):
    pass


def requirement(node: Node) -> int:
    kind = node["type"]
    n = len(node["children"])
    if kind == "AND":
        return n
    if kind == "OR":
        return 1
    if kind == "THRESHOLD":
        return int(node["threshold"])
    raise PolicyError(f"Unsupported node type {kind}")


def validate(tree: Node, trustee_ids: Iterable[str] | None = None) -> list[str]:
    """Validate shape. Repeated trustees are allowed.

    Returns the trustee id of every leaf in DFS order.  When ``trustee_ids`` is
    given, every leaf must name a member and every member must be referenced at
    least once.
    """
    leaves: list[str] = []

    def walk(node: Any, depth: int) -> None:
        if depth > MAX_DEPTH:
            raise PolicyError("Policy tree is too deep.")
        if not isinstance(node, dict):
            raise PolicyError("Every policy node must be an object.")
        kind = node.get("type")
        if kind == "LEAF":
            tid = node.get("trustee_id")
            if not isinstance(tid, str) or not tid:
                raise PolicyError("LEAF nodes require a trustee_id.")
            leaves.append(tid)
            if len(leaves) > MAX_LEAVES:
                raise PolicyError("Too many leaves.")
            return
        if kind not in ("AND", "OR", "THRESHOLD"):
            raise PolicyError(f"Unsupported node type {kind}")
        children = node.get("children")
        if not isinstance(children, list) or not 1 <= len(children) <= MAX_CHILDREN:
            raise PolicyError(f"{kind} requires 1..{MAX_CHILDREN} children.")
        if kind == "THRESHOLD":
            t = node.get("threshold")
            if isinstance(t, bool) or not isinstance(t, int) or not 1 <= t <= len(children):
                raise PolicyError("THRESHOLD must be between 1 and the child count.")
        for child in children:
            walk(child, depth + 1)

    walk(tree, 1)
    distinct = set(leaves)
    if len(distinct) > MAX_TRUSTEES:
        raise PolicyError("Too many distinct trustees.")
    if trustee_ids is not None:
        members = set(trustee_ids)
        if not distinct <= members:
            raise PolicyError("A leaf names a trustee that is not a member.")
        if distinct != members:
            raise PolicyError("Every member must be referenced by at least one leaf.")
    return leaves


def leaves_of(tree: Node) -> list[tuple[int, str, tuple[int, ...]]]:
    """(leaf_index, trustee_id, path) in DFS order."""
    out: list[tuple[int, str, tuple[int, ...]]] = []

    def walk(node: Node, path: tuple[int, ...]) -> None:
        if node["type"] == "LEAF":
            out.append((len(out), node["trustee_id"], path))
            return
        for i, child in enumerate(node["children"]):
            walk(child, path + (i,))

    walk(tree, ())
    return out


def trustees_of(tree: Node) -> list[str]:
    """Distinct trustees in first-appearance order."""
    seen: list[str] = []
    for _, tid, _ in leaves_of(tree):
        if tid not in seen:
            seen.append(tid)
    return seen


def leaves_by_trustee(tree: Node) -> dict[str, list[int]]:
    out: dict[str, list[int]] = {}
    for index, tid, _ in leaves_of(tree):
        out.setdefault(tid, []).append(index)
    return out


def _encode_node(node: Node) -> bytes:
    kind = node["type"]
    if kind == "LEAF":
        return C.encode(b"\x00", node["trustee_id"])
    tag = {"AND": b"\x01", "OR": b"\x02", "THRESHOLD": b"\x03"}[kind]
    head = [tag]
    if kind == "THRESHOLD":
        head.append(C.u64(int(node["threshold"])))
    else:
        head.append(C.u64(0))
    head.append(C.u64(len(node["children"])))
    return C.encode(*head, *[_encode_node(c) for c in node["children"]])


def tree_hash(tree: Node) -> bytes:
    """Hash of the logical policy structure (NOT the commitment tree)."""
    return C.sha256(C.encode("DeadDrop/v2/tree", _encode_node(tree)))


def evaluate(tree: Node, approved: set[str] | frozenset[str]) -> bool:
    if tree["type"] == "LEAF":
        return tree["trustee_id"] in approved
    ok = sum(1 for child in tree["children"] if evaluate(child, approved))
    return ok >= requirement(tree)


def minimal_qualified_sets(tree: Node) -> list[frozenset[str]]:
    """All inclusion-minimal trustee sets satisfying the policy."""

    def minimise(sets: list[frozenset[str]]) -> list[frozenset[str]]:
        unique = sorted(set(sets), key=lambda s: (len(s), sorted(s)))
        kept: list[frozenset[str]] = []
        for s in unique:
            if not any(k <= s for k in kept):
                kept.append(s)
        return kept

    def walk(node: Node) -> list[frozenset[str]]:
        if node["type"] == "LEAF":
            return [frozenset([node["trustee_id"]])]
        child_sets = [walk(c) for c in node["children"]]
        t = requirement(node)
        combos: list[frozenset[str]] = []
        for chosen in combinations(range(len(child_sets)), t):
            partial = [frozenset()]
            for idx in chosen:
                partial = [a | b for a in partial for b in child_sets[idx]]
                if len(partial) > MAX_MINIMAL_SETS:
                    raise PolicyError("Policy is too complex to analyse.")
            combos.extend(partial)
        return minimise(combos)

    return walk(tree)


def minimum_approvals(tree: Node) -> int:
    return min(len(s) for s in minimal_qualified_sets(tree))


# ---------------------------------------------------------------------------
# Refresh / revocation analysis (R1 of the architecture)
# ---------------------------------------------------------------------------
def refresh_immune_leaves(tree: Node) -> list[int]:
    """Leaves whose share a zero-sharing can never change.

    A leaf is immune iff every operator on its root path needs only one child
    (OR, THRESHOLD 1, or a single-child AND): the leaf then holds the root
    secret itself.
    """
    immune: list[int] = []

    def walk(node: Node, replicated: bool) -> None:
        if node["type"] == "LEAF":
            if replicated:
                immune.append(walk.counter)
            walk.counter += 1
            return
        here = replicated and requirement(node) == 1
        for child in node["children"]:
            walk(child, here)

    walk.counter = 0  # type: ignore[attr-defined]
    walk(tree, True)
    return immune


def singleton_qualified_trustees(tree: Node) -> list[str]:
    """Trustees that satisfy the policy alone (their old shares rebuild ``s``)."""
    return [t for t in trustees_of(tree) if evaluate(tree, frozenset([t]))]


def assess_revocation(tree: Node, trustee: str, hostile: bool = False) -> dict[str, Any]:
    """What a revocation of ``trustee`` can and cannot guarantee.

    Redistribution never invalidates an already-authorised old share set and
    never changes the DEK.  Only a re-key does.
    """
    if trustee not in trustees_of(tree):
        raise PolicyError("Unknown trustee.")
    remaining = frozenset(trustees_of(tree)) - {trustee}
    singleton = trustee in singleton_qualified_trustees(tree)
    can_redistribute = evaluate(tree, remaining)
    old_sets_with_trustee = [s for s in minimal_qualified_sets(tree) if trustee in s]
    rekey_required = singleton or hostile
    highest = "CONTRACT_REVOKED"
    if can_redistribute:
        highest = "REDISTRIBUTED"
    return {
        "trustee": trustee,
        "singleton_qualified": singleton,
        "rekey_required": rekey_required,
        "can_redistribute": can_redistribute,
        "highest_state_without_rekey": highest,
        "cryptographically_revoked_without_rekey": False,
        "old_authorised_sets_containing_trustee": [sorted(s) for s in old_sets_with_trustee],
        "blocked": not can_redistribute,
        "reason": (
            "Remaining trustees cannot satisfy the policy: redistribution is impossible. "
            "Choose freeze, re-protect from plaintext, or retire."
            if not can_redistribute
            else (
                "Trustee alone holds the secret: only a re-key revokes access."
                if singleton
                else "Redistribution blocks mixing with new shares; an old authorised set "
                "can still decrypt until a re-key."
            )
        ),
    }


def refresh_quorum_ok(tree: Node, contributors: Iterable[str]) -> bool:
    """A2: valid contributions must come from a qualified set."""
    return evaluate(tree, frozenset(contributors))


def required_ack_trustees(new_tree: Node) -> list[str]:
    """R3: every distinct leaf holder of the NEW tree, retained trustees included."""
    return trustees_of(new_tree)
