
import pytest

from app.services.policy_program import (
    compile_policy_program,
    evaluate_policy_program,
)


TRUSTEES = ["alice", "bob", "carol", "dave"]
WALLETS = [
    "0x0000000000000000000000000000000000000001",
    "0x0000000000000000000000000000000000000002",
    "0x0000000000000000000000000000000000000003",
    "0x0000000000000000000000000000000000000004",
]

TREE = {
    "type": "OR",
    "children": [
        {
            "type": "AND",
            "children": [
                {"type": "LEAF", "trustee_id": "alice"},
                {"type": "LEAF", "trustee_id": "bob"},
            ],
        },
        {
            "type": "THRESHOLD",
            "threshold": 2,
            "children": [
                {"type": "LEAF", "trustee_id": "carol"},
                {"type": "LEAF", "trustee_id": "dave"},
            ],
        },
    ],
}


@pytest.fixture
def program():
    return compile_policy_program(TREE, TRUSTEES)


def test_compiler_is_deterministic():
    first = compile_policy_program(TREE, TRUSTEES)
    second = compile_policy_program(TREE, TRUSTEES)

    assert first == second
    assert first.hex().startswith("00000001")


def test_and_branch_satisfies_policy(program):
    approved = {WALLETS[0], WALLETS[1]}

    assert evaluate_policy_program(
        program,
        WALLETS,
        approved,
    ) is True


def test_threshold_branch_satisfies_policy(program):
    approved = {WALLETS[2], WALLETS[3]}

    assert evaluate_policy_program(
        program,
        WALLETS,
        approved,
    ) is True


def test_wrong_pair_does_not_satisfy_policy(program):
    # Two approvals are not enough when they do not satisfy either branch.
    approved = {WALLETS[0], WALLETS[2]}

    assert evaluate_policy_program(
        program,
        WALLETS,
        approved,
    ) is False


def test_single_trustee_does_not_satisfy_policy(program):
    assert evaluate_policy_program(
        program,
        WALLETS,
        {WALLETS[0]},
    ) is False


def test_missing_assigned_trustee_is_rejected():
    incomplete_tree = {
        "type": "OR",
        "children": [
            {"type": "LEAF", "trustee_id": "alice"},
            {"type": "LEAF", "trustee_id": "bob"},
        ],
    }

    with pytest.raises(ValueError, match="Every assigned trustee"):
        compile_policy_program(
            incomplete_tree,
            TRUSTEES,
        )


def test_duplicate_trustee_ids_are_rejected():
    with pytest.raises(ValueError, match="Duplicate trustee IDs"):
        compile_policy_program(
            TREE,
            ["alice", "alice", "carol", "dave"],
        )


def test_invalid_leaf_index_is_rejected():
    with pytest.raises(ValueError, match="out of range"):
        evaluate_policy_program(
            bytes([0x00, 0x09]),
            WALLETS,
            set(),
        )


def test_truncated_instruction_is_rejected():
    with pytest.raises(ValueError, match="Truncated"):
        evaluate_policy_program(
            bytes([0x00]),
            WALLETS,
            set(),
        )


def test_unknown_opcode_is_rejected():
    with pytest.raises(ValueError, match="Unknown policy opcode"):
        evaluate_policy_program(
            bytes([0xFF]),
            WALLETS,
            set(),
        )
