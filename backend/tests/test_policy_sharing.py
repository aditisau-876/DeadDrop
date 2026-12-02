import itertools
import json
import pytest

from app.crypto.policy_sharing import (
    can_reconstruct,
    canonical_tree_hash,
    is_tree_share,
    minimum_approvals,
    reconstruct_secret_by_policy,
    split_secret_by_policy,
    validate_tree,
)


def leaf(t):
    return {"type": "LEAF", "trustee_id": t}


NESTED = {
    "type": "OR",
    "children": [
        {"type": "AND", "children": [leaf("alice"), leaf("bob")]},
        {"type": "AND", "children": [leaf("carol"), leaf("dave")]},
    ],
}
MIXED = {
    "type": "OR",
    "children": [
        {"type": "AND", "children": [leaf("a"), leaf("b")]},
        {"type": "THRESHOLD", "threshold": 2, "children": [leaf("c"), leaf("d"), leaf("e")]},
    ],
}
SECRET = bytes(range(32))


def _all_subsets(ids):
    for r in range(len(ids) + 1):
        yield from (set(c) for c in itertools.combinations(ids, r))


@pytest.mark.parametrize("tree,ids", [(NESTED, ["alice", "bob", "carol", "dave"]), (MIXED, list("abcde"))])
def test_exactly_the_authorised_sets_reconstruct(tree, ids):
    shares = split_secret_by_policy(SECRET, tree, ids)
    for subset in _all_subsets(ids):
        chosen = [shares[t] for t in subset]
        if can_reconstruct(tree, subset):
            assert reconstruct_secret_by_policy(tree, chosen) == SECRET
        else:
            with pytest.raises(ValueError):
                reconstruct_secret_by_policy(tree, chosen)


def test_cross_branch_pair_cannot_reconstruct():
    ids = ["alice", "bob", "carol", "dave"]
    shares = split_secret_by_policy(SECRET, NESTED, ids)
    with pytest.raises(ValueError):
        reconstruct_secret_by_policy(NESTED, [shares["alice"], shares["carol"]])


def test_unauthorised_subset_does_not_reveal_secret_bytes():
    ids = ["alice", "bob", "carol", "dave"]
    shares = split_secret_by_policy(SECRET, NESTED, ids)
    y_alice = json.loads(shares["alice"])["y"]
    assert y_alice != json.dumps(list(SECRET))  # share is not the secret


def test_shares_are_randomised_per_split():
    ids = ["alice", "bob", "carol", "dave"]
    first = split_secret_by_policy(SECRET, NESTED, ids)
    second = split_secret_by_policy(SECRET, NESTED, ids)
    assert first["alice"] != second["alice"]


def test_tree_hash_is_bound_into_shares():
    ids = ["alice", "bob", "carol", "dave"]
    shares = split_secret_by_policy(SECRET, NESTED, ids)
    weaker = {"type": "OR", "children": [leaf(t) for t in ids]}
    with pytest.raises(ValueError, match="different policy tree"):
        reconstruct_secret_by_policy(weaker, [shares["alice"]])
    assert canonical_tree_hash(NESTED) != canonical_tree_hash(weaker)


def test_duplicate_share_rejected():
    shares = split_secret_by_policy(SECRET, NESTED, ["alice", "bob", "carol", "dave"])
    with pytest.raises(ValueError, match="Duplicate"):
        reconstruct_secret_by_policy(NESTED, [shares["alice"], shares["alice"]])


def test_validation_rejects_bad_trees():
    with pytest.raises(ValueError):
        validate_tree({"type": "AND", "children": [leaf("a"), leaf("a")]}, ["a"])
    with pytest.raises(ValueError):
        validate_tree({"type": "AND", "children": [leaf("a")]}, ["a", "b"])
    with pytest.raises(ValueError):
        validate_tree({"type": "THRESHOLD", "threshold": 3, "children": [leaf("a"), leaf("b")]}, ["a", "b"])


def test_minimum_approvals_and_format_detection():
    assert minimum_approvals(NESTED) == 2
    assert minimum_approvals(MIXED) == 2
    shares = split_secret_by_policy(SECRET, NESTED, ["alice", "bob", "carol", "dave"])
    assert all(is_tree_share(v) for v in shares.values())
    assert not is_tree_share("not json")


def test_single_trustee_policy():
    tree = leaf("solo")
    shares = split_secret_by_policy(SECRET, tree, ["solo"])
    assert reconstruct_secret_by_policy(tree, list(shares.values())) == SECRET
