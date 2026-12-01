// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title PolicyProgram
/// @notice Validates and evaluates DeadDrop's postfix policy bytecode.
library PolicyProgram {
    uint8 internal constant LEAF = 0x00;
    uint8 internal constant AND = 0x01;
    uint8 internal constant OR = 0x02;
    uint8 internal constant THRESHOLD = 0x03;

    uint256 internal constant MAX_TRUSTEES = 16;
    uint256 internal constant MAX_PROGRAM_BYTES = 256;

    /// @notice Validate bytecode and ensure every trustee index occurs once.
    function validate(bytes memory program, uint256 trusteeCount) internal pure {
        require(trusteeCount > 0 && trusteeCount <= MAX_TRUSTEES, "INVALID_TRUSTEE_COUNT");
        require(program.length > 0 && program.length <= MAX_PROGRAM_BYTES, "INVALID_PROGRAM_SIZE");

        uint256 offset = 0;
        uint256 depth = 0;
        uint256 referenced = 0;

        while (offset < program.length) {
            uint8 opcode = uint8(program[offset]);
            offset++;

            if (opcode == LEAF) {
                require(offset < program.length, "TRUNCATED_LEAF");

                uint8 index = uint8(program[offset]);
                offset++;

                require(uint256(index) < trusteeCount, "TRUSTEE_INDEX_OUT_OF_RANGE");

                uint256 bit = uint256(1) << index;
                require((referenced & bit) == 0, "DUPLICATE_TRUSTEE_INDEX");

                referenced |= bit;
                depth++;
                continue;
            }

            if (opcode == AND || opcode == OR) {
                require(offset < program.length, "TRUNCATED_OPERATOR");

                uint256 childCount = uint8(program[offset]);
                offset++;

                require(childCount > 0 && childCount <= depth, "INVALID_CHILD_COUNT");

                depth = depth - childCount + 1;
                continue;
            }

            if (opcode == THRESHOLD) {
                require(offset + 1 < program.length, "TRUNCATED_THRESHOLD");

                uint256 threshold = uint8(program[offset]);
                uint256 childCount = uint8(program[offset + 1]);
                offset += 2;

                require(childCount > 0 && childCount <= depth, "INVALID_CHILD_COUNT");
                require(threshold > 0 && threshold <= childCount, "INVALID_THRESHOLD");

                depth = depth - childCount + 1;
                continue;
            }

            revert("UNKNOWN_OPCODE");
        }

        require(depth == 1, "INVALID_PROGRAM_STACK");

        uint256 expectedMask = (uint256(1) << trusteeCount) - 1;
        require(referenced == expectedMask, "TRUSTEE_SET_MISMATCH");
    }

    /// @notice Evaluate bytecode using one approval boolean per trustee index.
    function evaluate(bytes memory program, bool[] memory trusteeApprovals) internal pure returns (bool) {
        validate(program, trusteeApprovals.length);

        bool[256] memory stack;
        uint256 depth = 0;
        uint256 offset = 0;

        while (offset < program.length) {
            uint8 opcode = uint8(program[offset]);
            offset++;

            if (opcode == LEAF) {
                uint8 index = uint8(program[offset]);
                offset++;

                stack[depth] = trusteeApprovals[index];
                depth++;
                continue;
            }

            uint256 threshold;
            uint256 childCount;

            if (opcode == AND || opcode == OR) {
                childCount = uint8(program[offset]);
                offset++;

                threshold = opcode == AND ? childCount : 1;
            } else {
                threshold = uint8(program[offset]);
                childCount = uint8(program[offset + 1]);
                offset += 2;
            }

            uint256 start = depth - childCount;
            uint256 satisfied = 0;

            for (uint256 i = start; i < depth; i++) {
                if (stack[i]) {
                    satisfied++;
                }
            }

            depth = start;
            stack[depth] = satisfied >= threshold;
            depth++;
        }

        return stack[0];
    }
}
