"""Readiness must evaluate the policy tree, not compare a flat count to a threshold."""
from app.services.access_structure import evaluate, minimum_approvals


def leaf(t):
    return {"type": "LEAF", "trustee_id": t}


NESTED = {
    "type": "OR",
    "children": [
        {"type": "AND", "children": [leaf("a"), leaf("b")]},
        {"type": "AND", "children": [leaf("c"), leaf("d")]},
    ],
}


def flat_count_ready(valid, threshold):
    """The previous (wrong) rule: enough shares by count."""
    return threshold >= 2 and len(valid) >= threshold


def test_flat_count_accepts_an_unauthorised_cross_branch_pair():
    valid = {"a", "c"}
    assert flat_count_ready(valid, minimum_approvals(NESTED))  # old rule: "ready"
    assert not evaluate(NESTED, valid)                          # real policy: not authorised


def test_flat_count_rejects_nothing_it_should_accept_and_policy_accepts_real_branches():
    assert evaluate(NESTED, {"a", "b"}) and evaluate(NESTED, {"c", "d"})
    assert not evaluate(NESTED, {"a"}) and not evaluate(NESTED, set())
    assert evaluate(NESTED, {"a", "b", "c"})


def test_or_rooted_policy_with_threshold_one_is_not_blocked_by_the_old_threshold_ge_2_rule():
    single = {"type": "OR", "children": [leaf("a"), {"type": "AND", "children": [leaf("b"), leaf("c")]}]}
    assert minimum_approvals(single) == 1
    assert not flat_count_ready({"a"}, 1)   # old rule demanded threshold >= 2
    assert evaluate(single, {"a"})
