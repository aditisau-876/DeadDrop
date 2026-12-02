"""Policy-bound secret sharing (recursive Shamir over the policy tree).

Why this exists
---------------
The on-chain policy program decides *who may authorise* a recovery, but a flat
``t``-of-``n`` Shamir split decides *who can reconstruct*.  For a nested policy
such as ``(Alice AND Bob) OR (Carol AND Dave)`` a flat threshold of 2 lets
Alice + Carol rebuild the key off-chain even though the contract rejects them.

This module makes the cryptography enforce exactly the same access structure
as the policy tree:

* ``LEAF``       -> the node secret is handed to that trustee.
* ``OR``         -> every child receives the node secret (any one child suffices).
* ``AND``        -> n-of-n Shamir sharing between the children.
* ``THRESHOLD``  -> t-of-n Shamir sharing between the children.

Each child's value is then treated as the secret of that child's sub-tree, so
any monotone formula in which every trustee appears once is supported - the
same restriction the contract enforces ("every trustee exactly once").

The share wire format is a JSON string, identical to the browser implementation
in ``frontend/src/lib/crypto/policySharing.ts``::

    {"scheme":"deaddrop-tree-v1","trustee_id":"...","tree":"<sha256>","y":"<b64>"}

``tree`` is the SHA-256 of the canonical tree JSON so a recoverer can detect a
substituted or re-ordered policy tree before reconstructing.

This module is self-contained on purpose (no third-party imports) so it can be
reviewed and tested in isolation.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from typing import Any, Iterable, Mapping

SCHEME = "deaddrop-tree-v1"
MAX_NODES = 100
MAX_DEPTH = 12
MAX_CHILDREN = 20  # x-coordinates are child index + 1, so < 255 always holds


# --------------------------------------------------------------------------
# GF(2^8) arithmetic (AES polynomial 0x11b) - same field as secret_sharing.py
# --------------------------------------------------------------------------
def _mul(a: int, b: int) -> int:
    result = 0
    while b:
        if b & 1:
            result ^= a
        high = a & 0x80
        a = (a << 1) & 0xFF
        if high:
            a ^= 0x1B
        b >>= 1
    return result


def _inv(a: int) -> int:
    if a == 0:
        raise ValueError("Zero has no inverse in GF(256).")
    result, base, exp = 1, a, 254
    while exp:
        if exp & 1:
            result = _mul(result, base)
        base = _mul(base, base)
        exp >>= 1
    return result


def _shamir_split(secret: bytes, threshold: int, count: int) -> list[bytes]:
    """Return ``count`` shares (x = 1..count) of a ``threshold``-of-``count`` split."""
    if not 1 <= threshold <= count <= MAX_CHILDREN:
        raise ValueError("Invalid threshold or child count.")
    if threshold == 1:
        return [bytes(secret) for _ in range(count)]  # replication

    coefficients = [os.urandom(threshold - 1) for _ in secret]
    shares = []
    for x in range(1, count + 1):
        y = bytearray(len(secret))
        for i, byte in enumerate(secret):
            value, power = byte, x
            for coefficient in coefficients[i]:
                value ^= _mul(coefficient, power)
                power = _mul(power, x)
            y[i] = value
        shares.append(bytes(y))
    return shares


def _interpolate_at_zero(points: list[tuple[int, bytes]]) -> bytes:
    if len({x for x, _ in points}) != len(points):
        raise ValueError("Duplicate share coordinates.")
    length = len(points[0][1])
    if any(len(y) != length for _, y in points):
        raise ValueError("Share lengths do not match.")
    out = bytearray(length)
    for i, (xi, yi) in enumerate(points):
        coefficient = 1
        for j, (xj, _) in enumerate(points):
            if i != j:
                coefficient = _mul(coefficient, _mul(xj, _inv(xi ^ xj)))
        for k, byte in enumerate(yi):
            out[k] ^= _mul(byte, coefficient)
    return bytes(out)


# --------------------------------------------------------------------------
# Tree helpers
# --------------------------------------------------------------------------
def _requirement(node: Mapping[str, Any]) -> int:
    """How many children must be available for this operator node."""
    kind = node["type"]
    children = node["children"]
    if kind == "AND":
        return len(children)
    if kind == "OR":
        return 1
    if kind == "THRESHOLD":
        return int(node["threshold"])
    raise ValueError(f"Unsupported policy node type: {kind}")


def validate_tree(tree: Mapping[str, Any], trustee_ids: Iterable[str]) -> list[str]:
    """Validate shape + leaf set. Returns leaf trustee ids in tree order."""
    allowed = set(trustee_ids)
    leaves: list[str] = []
    nodes = 0

    def walk(node: Any, depth: int) -> None:
        nonlocal nodes
        nodes += 1
        if nodes > MAX_NODES or depth > MAX_DEPTH:
            raise ValueError("Policy tree is too large or too deeply nested.")
        if not isinstance(node, dict):
            raise ValueError("Every policy node must be an object.")
        kind = node.get("type")
        if kind == "LEAF":
            trustee = node.get("trustee_id")
            if not isinstance(trustee, str) or not trustee:
                raise ValueError("LEAF nodes require a trustee_id.")
            if trustee in leaves:
                raise ValueError(f"Trustee {trustee} appears more than once.")
            if trustee not in allowed:
                raise ValueError(f"Trustee {trustee} is not assigned to this policy.")
            leaves.append(trustee)
            return
        if kind not in ("AND", "OR", "THRESHOLD"):
            raise ValueError(f"Unsupported policy node type: {kind}")
        children = node.get("children")
        if not isinstance(children, list) or not 0 < len(children) <= MAX_CHILDREN:
            raise ValueError(f"{kind} requires 1..{MAX_CHILDREN} children.")
        if kind == "THRESHOLD":
            t = node.get("threshold")
            if not isinstance(t, int) or isinstance(t, bool) or not 1 <= t <= len(children):
                raise ValueError("THRESHOLD must be between 1 and the child count.")
        for child in children:
            walk(child, depth + 1)

    walk(tree, 1)
    if set(leaves) != allowed:
        raise ValueError("The policy tree must reference every assigned trustee exactly once.")
    return leaves


def canonical_tree_json(tree: Mapping[str, Any]) -> str:
    return json.dumps(tree, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_tree_hash(tree: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_tree_json(tree).encode("utf-8")).hexdigest()


def minimum_approvals(node: Mapping[str, Any]) -> int:
    """Smallest number of trustees that can satisfy the tree (display value)."""
    if node["type"] == "LEAF":
        return 1
    costs = sorted(minimum_approvals(child) for child in node["children"])
    return sum(costs[: _requirement(node)])


def can_reconstruct(node: Mapping[str, Any], available: set[str]) -> bool:
    """Pure access-structure check (no secrets involved)."""
    if node["type"] == "LEAF":
        return node["trustee_id"] in available
    ok = sum(1 for child in node["children"] if can_reconstruct(child, available))
    return ok >= _requirement(node)


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------
def split_secret_by_policy(
    secret: bytes, tree: Mapping[str, Any], trustee_ids: Iterable[str]
) -> dict[str, str]:
    """Split ``secret`` so that exactly the sets satisfying ``tree`` can rebuild it."""
    if not secret:
        raise ValueError("Secret cannot be empty.")
    validate_tree(tree, trustee_ids)
    tree_hash = canonical_tree_hash(tree)
    leaf_values: dict[str, bytes] = {}

    def share(node: Mapping[str, Any], value: bytes) -> None:
        if node["type"] == "LEAF":
            leaf_values[node["trustee_id"]] = value
            return
        children = node["children"]
        parts = _shamir_split(value, _requirement(node), len(children))
        for child, part in zip(children, parts):
            share(child, part)

    share(tree, bytes(secret))
    return {
        trustee: json.dumps(
            {
                "scheme": SCHEME,
                "trustee_id": trustee,
                "tree": tree_hash,
                "y": base64.b64encode(value).decode("ascii"),
            },
            separators=(",", ":"),
        )
        for trustee, value in leaf_values.items()
    }


def is_tree_share(value: str) -> bool:
    try:
        item = json.loads(value)
    except (TypeError, ValueError):
        return False
    return isinstance(item, dict) and item.get("scheme") == SCHEME


def _parse(value: str, expected_tree_hash: str) -> tuple[str, bytes]:
    try:
        item = json.loads(value)
        if item["scheme"] != SCHEME:
            raise ValueError
        trustee, tree_hash = item["trustee_id"], item["tree"]
        y = base64.b64decode(item["y"], validate=True)
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("Invalid DeadDrop policy share.") from exc
    if tree_hash != expected_tree_hash:
        raise ValueError("Share was created for a different policy tree.")
    if not isinstance(trustee, str) or not y:
        raise ValueError("Invalid DeadDrop policy share.")
    return trustee, y


def reconstruct_secret_by_policy(tree: Mapping[str, Any], shares: Iterable[str]) -> bytes:
    """Rebuild the secret from released shares; raises if the set is not authorised."""
    tree_hash = canonical_tree_hash(tree)
    parsed: dict[str, bytes] = {}
    for value in shares:
        trustee, y = _parse(value, tree_hash)
        if trustee in parsed:
            raise ValueError("Duplicate trustee share supplied.")
        parsed[trustee] = y

    def rebuild(node: Mapping[str, Any]) -> bytes | None:
        if node["type"] == "LEAF":
            return parsed.get(node["trustee_id"])
        need = _requirement(node)
        points: list[tuple[int, bytes]] = []
        for index, child in enumerate(node["children"]):
            result = rebuild(child)
            if result is not None:
                points.append((index + 1, result))
            if len(points) == need:
                break
        if len(points) < need:
            return None
        return points[0][1] if need == 1 else _interpolate_at_zero(points)

    secret = rebuild(tree)
    if secret is None:
        raise ValueError("The supplied shares do not satisfy the policy.")
    return secret
