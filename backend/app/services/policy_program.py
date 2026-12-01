
from __future__ import annotations

from typing import Any

from app.services.access_structure import validate_policy_tree


# Post-order bytecode:
# LEAF      = 0x00, followed by trustee index
# AND       = 0x01, followed by child count
# OR        = 0x02, followed by child count
# THRESHOLD = 0x03, followed by threshold, then child count
#
# Example: (Trustee 0 AND Trustee 1) OR Trustee 2
# 00 00 00 01 02 02 00 02 02 03

OP_LEAF = 0x00
OP_AND = 0x01
OP_OR = 0x02
OP_THRESHOLD = 0x03

MAX_TRUSTEES = 16
MAX_PROGRAM_BYTES = 256
MAX_POLICY_NODES = 100


def compile_policy_program(
    policy_tree: dict[str, Any],
    trustee_ids: list[str],
) -> bytes:
    """
    Compile a validated policy tree into deterministic postfix bytecode.

    Trustee indices refer to the exact order of trustee_ids supplied
    to this function. Every assigned trustee must appear exactly once.
    """

    if not isinstance(trustee_ids, list) or not trustee_ids:
        raise ValueError("At least one trustee is required.")

    if len(trustee_ids) > MAX_TRUSTEES:
        raise ValueError(
            f"At most {MAX_TRUSTEES} trustees are supported on-chain."
        )

    if len(set(trustee_ids)) != len(trustee_ids):
        raise ValueError("Duplicate trustee IDs are not allowed.")

    trustee_indexes = {
        trustee_id: index
        for index, trustee_id in enumerate(trustee_ids)
    }

    validate_policy_tree(
        policy_tree,
        set(trustee_ids),
    )

    encoded = bytearray()
    referenced_trustees: set[str] = set()
    node_count = 0

    def walk(node: dict[str, Any]) -> None:
        nonlocal node_count

        node_count += 1

        if node_count > MAX_POLICY_NODES:
            raise ValueError("Policy program contains too many nodes.")

        node_type = node.get("type")

        if node_type == "LEAF":
            trustee_id = node["trustee_id"]

            if trustee_id not in trustee_indexes:
                raise ValueError(
                    f"Unknown trustee in policy tree: {trustee_id}"
                )

            if trustee_id in referenced_trustees:
                raise ValueError(
                    f"Trustee appears more than once: {trustee_id}"
                )

            referenced_trustees.add(trustee_id)

            encoded.append(OP_LEAF)
            encoded.append(trustee_indexes[trustee_id])
            return

        children = node.get("children")

        if not isinstance(children, list) or not children:
            raise ValueError("Policy operator requires children.")

        if len(children) > 255:
            raise ValueError("Too many children in policy operator.")

        # Post-order: each child produces one boolean stack value.
        for child in children:
            walk(child)

        if node_type == "AND":
            encoded.extend((OP_AND, len(children)))
        elif node_type == "OR":
            encoded.extend((OP_OR, len(children)))
        elif node_type == "THRESHOLD":
            threshold = node.get("threshold")

            if (
                not isinstance(threshold, int)
                or isinstance(threshold, bool)
                or threshold < 1
                or threshold > len(children)
            ):
                raise ValueError("Invalid threshold operator.")

            encoded.extend(
                (OP_THRESHOLD, threshold, len(children))
            )
        else:
            raise ValueError(
                f"Unsupported policy operator: {node_type}"
            )

        if len(encoded) > MAX_PROGRAM_BYTES:
            raise ValueError("Compiled policy program is too large.")

    walk(policy_tree)

    missing = set(trustee_ids) - referenced_trustees

    if missing:
        raise ValueError(
            "Every assigned trustee must appear exactly once in "
            f"the on-chain policy tree. Missing: {sorted(missing)}"
        )

    if len(referenced_trustees) != len(trustee_ids):
        raise ValueError(
            "The policy tree must reference every assigned trustee exactly once."
        )

    if not encoded or len(encoded) > MAX_PROGRAM_BYTES:
        raise ValueError("Invalid compiled policy program size.")

    return bytes(encoded)


def evaluate_policy_program(
    program: bytes,
    trustee_wallets: list[str],
    approved_wallets: set[str],
) -> bool:
    """
    Python reference evaluator for the exact bytecode consumed on-chain.

    Wallet comparisons are case-insensitive. This function is useful
    for tests and backend cross-checks; Solidity remains authoritative
    after the contract implementation is deployed.
    """

    if not isinstance(program, bytes) or not program:
        raise ValueError("Policy program must be non-empty bytes.")

    if len(program) > MAX_PROGRAM_BYTES:
        raise ValueError("Policy program is too large.")

    if not trustee_wallets or len(trustee_wallets) > MAX_TRUSTEES:
        raise ValueError("Invalid trustee wallet list.")

    normalized_wallets = [
        wallet.lower()
        for wallet in trustee_wallets
    ]
    normalized_approved = {
        wallet.lower()
        for wallet in approved_wallets
    }

    if len(set(normalized_wallets)) != len(normalized_wallets):
        raise ValueError("Duplicate trustee wallets are not allowed.")

    stack: list[bool] = []
    offset = 0

    while offset < len(program):
        opcode = program[offset]
        offset += 1

        if opcode == OP_LEAF:
            if offset >= len(program):
                raise ValueError("Truncated LEAF instruction.")

            trustee_index = program[offset]
            offset += 1

            if trustee_index >= len(normalized_wallets):
                raise ValueError("LEAF trustee index is out of range.")

            stack.append(
                normalized_wallets[trustee_index]
                in normalized_approved
            )
            continue

        if opcode in (OP_AND, OP_OR):
            if offset >= len(program):
                raise ValueError("Truncated operator instruction.")

            child_count = program[offset]
            offset += 1
            threshold = child_count if opcode == OP_AND else 1

        elif opcode == OP_THRESHOLD:
            if offset + 1 >= len(program):
                raise ValueError("Truncated THRESHOLD instruction.")

            threshold = program[offset]
            child_count = program[offset + 1]
            offset += 2

            if threshold < 1 or threshold > child_count:
                raise ValueError("Invalid THRESHOLD instruction.")

        else:
            raise ValueError(f"Unknown policy opcode: {opcode}")

        if child_count < 1 or child_count > len(stack):
            raise ValueError("Invalid policy stack operation.")

        child_results = stack[-child_count:]
        del stack[-child_count:]

        stack.append(
            sum(child_results) >= threshold
        )

    if len(stack) != 1:
        raise ValueError("Policy program did not produce one result.")

    return stack[0]
