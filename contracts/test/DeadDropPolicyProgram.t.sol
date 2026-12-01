// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {DeadDrop} from "../src/DeadDrop.sol";

interface VmPolicyProgram {
    function addr(uint256 privateKey) external returns (address);

    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
}

contract DeadDropPolicyProgramTest {
    VmPolicyProgram private constant vm = VmPolicyProgram(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant ALICE_KEY = 0xA11CE;
    uint256 private constant BOB_KEY = 0xB0B;
    uint256 private constant CAROL_KEY = 0xCA701;
    uint256 private constant DAVE_KEY = 0xDA7E;

    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    bytes32 private constant APPROVAL_TYPEHASH = keccak256(
        "RecoveryApproval(string recoveryId,string policyId,string trusteeId,string incidentHash,uint256 policyVersion,uint256 policyEpoch)"
    );

    string private constant POLICY_ID = "nested-policy";
    string private constant RECOVERY_ID = "nested-recovery";
    string private constant INCIDENT = "nested-incident";

    DeadDrop private deadDrop;

    address private alice;
    address private bob;
    address private carol;
    address private dave;

    // Postfix program:
    // LEAF 0
    // LEAF 1
    // AND 2
    // LEAF 2
    // LEAF 3
    // AND 2
    // OR 2
    //
    // Meaning: (Alice AND Bob) OR (Carol AND Dave)
    bytes private constant PROGRAM = hex"0000000101020002000301020202";

    function setUp() public {
        deadDrop = new DeadDrop();

        alice = vm.addr(ALICE_KEY);
        bob = vm.addr(BOB_KEY);
        carol = vm.addr(CAROL_KEY);
        dave = vm.addr(DAVE_KEY);

        address[] memory wallets = new address[](4);

        wallets[0] = alice;
        wallets[1] = bob;
        wallets[2] = carol;
        wallets[3] = dave;

        deadDrop.registerPolicyWithProgram(POLICY_ID, keccak256("nested-policy-hash"), wallets, PROGRAM, 0);

        deadDrop.requestRecovery(RECOVERY_ID, POLICY_ID, keccak256(bytes(INCIDENT)), uint64(block.timestamp + 1 days));
    }

    function _digest(string memory trusteeId) internal view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                APPROVAL_TYPEHASH,
                keccak256(bytes(RECOVERY_ID)),
                keccak256(bytes(POLICY_ID)),
                keccak256(bytes(trusteeId)),
                keccak256(bytes(INCIDENT)),
                uint256(1),
                uint256(1)
            )
        );

        bytes32 domainSeparator = keccak256(
            abi.encode(DOMAIN_TYPEHASH, keccak256("DeadDrop"), keccak256("1"), block.chainid, address(deadDrop))
        );

        return keccak256(abi.encodePacked("\x19\x01", domainSeparator, structHash));
    }

    function _signature(uint256 privateKey, string memory trusteeId) internal returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privateKey, _digest(trusteeId));

        return abi.encodePacked(r, s, v);
    }

    function _approve(uint256 privateKey, string memory trusteeId) internal {
        deadDrop.submitApproval(RECOVERY_ID, POLICY_ID, trusteeId, INCIDENT, _signature(privateKey, trusteeId));
    }

    function testFirstAndBranchCanExecuteRecovery() public {
        _approve(ALICE_KEY, "alice");
        _approve(BOB_KEY, "bob");

        bytes32 artifactHash = keccak256("recovered-artifact");

        deadDrop.executeRecovery(RECOVERY_ID, artifactHash);

        require(
            deadDrop.recoveryArtifactHashes(keccak256(bytes(RECOVERY_ID))) == artifactHash,
            "FIRST_BRANCH_DID_NOT_EXECUTE"
        );
    }

    function testSecondAndBranchCanExecuteRecovery() public {
        _approve(CAROL_KEY, "carol");
        _approve(DAVE_KEY, "dave");

        bytes32 artifactHash = keccak256("recovered-artifact");

        deadDrop.executeRecovery(RECOVERY_ID, artifactHash);

        require(
            deadDrop.recoveryArtifactHashes(keccak256(bytes(RECOVERY_ID))) == artifactHash,
            "SECOND_BRANCH_DID_NOT_EXECUTE"
        );
    }

    function testTwoApprovalsFromDifferentBranchesAreInsufficient() public {
        _approve(ALICE_KEY, "alice");
        _approve(CAROL_KEY, "carol");

        (bool success,) = address(deadDrop)
            .call(abi.encodeCall(deadDrop.executeRecovery, (RECOVERY_ID, keccak256("recovered-artifact"))));

        require(!success, "INVALID_COMBINATION_EXECUTED");
    }

    function testSingleApprovalIsInsufficient() public {
        _approve(ALICE_KEY, "alice");

        (bool success,) = address(deadDrop)
            .call(abi.encodeCall(deadDrop.executeRecovery, (RECOVERY_ID, keccak256("recovered-artifact"))));

        require(!success, "SINGLE_APPROVAL_EXECUTED");
    }

    function testProgramIsStoredAndHashMatches() public view {
        require(deadDrop.hasPolicyProgram(POLICY_ID), "PROGRAM_NOT_STORED");

        bytes memory storedProgram = deadDrop.getPolicyProgram(POLICY_ID);

        require(
            keccak256(storedProgram) == deadDrop.policyProgramHash(keccak256(bytes(POLICY_ID))), "PROGRAM_HASH_MISMATCH"
        );

        require(keccak256(storedProgram) == keccak256(PROGRAM), "STORED_PROGRAM_MISMATCH");
    }

    function testRegistrationRejectsDuplicateTrusteeIndex() public {
        address[] memory wallets = new address[](2);

        wallets[0] = alice;
        wallets[1] = bob;

        // Both LEAF instructions refer to index zero.
        bytes memory invalidProgram = hex"000000000102";

        (bool success,) = address(deadDrop)
            .call(
                abi.encodeCall(
                    deadDrop.registerPolicyWithProgram,
                    ("invalid-duplicate-policy", keccak256("invalid-policy-hash"), wallets, invalidProgram, uint64(0))
                )
            );

        require(!success, "DUPLICATE_LEAF_ACCEPTED");
    }

    function testRegistrationRejectsMissingTrustee() public {
        address[] memory wallets = new address[](2);

        wallets[0] = alice;
        wallets[1] = bob;

        // Only trustee index zero is referenced.
        bytes memory invalidProgram = hex"0000";

        (bool success,) = address(deadDrop)
            .call(
                abi.encodeCall(
                    deadDrop.registerPolicyWithProgram,
                    ("invalid-missing-policy", keccak256("invalid-policy-hash"), wallets, invalidProgram, uint64(0))
                )
            );

        require(!success, "MISSING_TRUSTEE_ACCEPTED");
    }

    function testRegistrationRejectsUnknownOpcode() public {
        address[] memory wallets = new address[](1);

        wallets[0] = alice;

        // A valid leaf followed by an invalid opcode.
        bytes memory invalidProgram = hex"0000ff";

        (bool success,) = address(deadDrop)
            .call(
                abi.encodeCall(
                    deadDrop.registerPolicyWithProgram,
                    ("invalid-opcode-policy", keccak256("invalid-policy-hash"), wallets, invalidProgram, uint64(0))
                )
            );

        require(!success, "UNKNOWN_OPCODE_ACCEPTED");
    }

    function testRegistrationRejectsInvalidThreshold() public {
        address[] memory wallets = new address[](2);

        wallets[0] = alice;
        wallets[1] = bob;

        // Two leaves followed by THRESHOLD 3 OF 2.
        bytes memory invalidProgram = hex"00000001030302";

        (bool success,) = address(deadDrop)
            .call(
                abi.encodeCall(
                    deadDrop.registerPolicyWithProgram,
                    (
                        "invalid-threshold-policy",
                        keccak256("invalid-threshold-hash"),
                        wallets,
                        invalidProgram,
                        uint64(0)
                    )
                )
            );

        require(!success, "INVALID_THRESHOLD_ACCEPTED");
    }

    function testThresholdBranchCanExecuteRecovery() public {
        string memory thresholdPolicyId = "threshold-policy";
        string memory thresholdRecoveryId = "threshold-recovery";
        string memory thresholdIncident = "threshold-incident";

        uint256 eveKey = 0xE7E;
        address eve = vm.addr(eveKey);

        address[] memory wallets = new address[](5);
        wallets[0] = alice;
        wallets[1] = bob;
        wallets[2] = carol;
        wallets[3] = dave;
        wallets[4] = eve;

        // (Alice AND Bob) OR (2-of-3 Carol, Dave, Eve)
        bytes memory thresholdProgram = hex"0000000101020002000300040302030202";

        deadDrop.registerPolicyWithProgram(
            thresholdPolicyId, keccak256("threshold-policy-hash"), wallets, thresholdProgram, 0
        );

        deadDrop.requestRecovery(
            thresholdRecoveryId,
            thresholdPolicyId,
            keccak256(bytes(thresholdIncident)),
            uint64(block.timestamp + 1 days)
        );

        _approveFor(thresholdRecoveryId, thresholdPolicyId, thresholdIncident, CAROL_KEY, "carol");
        _approveFor(thresholdRecoveryId, thresholdPolicyId, thresholdIncident, DAVE_KEY, "dave");

        bytes32 artifactHash = keccak256("threshold-recovered-artifact");
        deadDrop.executeRecovery(thresholdRecoveryId, artifactHash);

        require(
            deadDrop.recoveryArtifactHashes(keccak256(bytes(thresholdRecoveryId))) == artifactHash,
            "THRESHOLD_BRANCH_DID_NOT_EXECUTE"
        );
    }

    function _approveFor(
        string memory targetRecoveryId,
        string memory targetPolicyId,
        string memory targetIncident,
        uint256 privateKey,
        string memory trusteeId
    ) internal {
        bytes32 structHash = keccak256(
            abi.encode(
                APPROVAL_TYPEHASH,
                keccak256(bytes(targetRecoveryId)),
                keccak256(bytes(targetPolicyId)),
                keccak256(bytes(trusteeId)),
                keccak256(bytes(targetIncident)),
                uint256(1),
                uint256(1)
            )
        );
        bytes32 domainSeparator = keccak256(
            abi.encode(DOMAIN_TYPEHASH, keccak256("DeadDrop"), keccak256("1"), block.chainid, address(deadDrop))
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", domainSeparator, structHash));
        (uint8 v, bytes32 r, bytes32 sigS) = vm.sign(privateKey, digest);
        deadDrop.submitApproval(
            targetRecoveryId, targetPolicyId, trusteeId, targetIncident, abi.encodePacked(r, sigS, v)
        );
    }

    function testRegistrationRejectsTooManyTrustees() public {
        address[] memory wallets = new address[](17);

        for (uint256 i = 0; i < wallets.length; i++) {
            wallets[i] = address(uint160(i + 1));
        }

        // The function must reject the trustee count before registration.
        (bool success,) = address(deadDrop)
            .call(
                abi.encodeCall(
                    deadDrop.registerPolicyWithProgram,
                    ("too-many-trustees-policy", keccak256("too-many-trustees-hash"), wallets, hex"0000", uint64(0))
                )
            );

        require(!success, "TOO_MANY_TRUSTEES_ACCEPTED");
    }
}
