// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {DeadDrop} from "../src/DeadDrop.sol";

interface VmHardening {
    function addr(uint256 privateKey) external returns (address);

    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);

    function prank(address sender) external;
}

/// @notice Regression tests for the hardening pass:
///         isPolicySatisfied(), requester/executor authorisation, legacy-epoch guard.
contract DeadDropHardeningTest {
    VmHardening private constant vm = VmHardening(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant ALICE_KEY = 0xA11CE;
    uint256 private constant BOB_KEY = 0xB0B;
    uint256 private constant CAROL_KEY = 0xCA701;
    uint256 private constant DAVE_KEY = 0xDA7E;

    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    bytes32 private constant APPROVAL_TYPEHASH = keccak256(
        "RecoveryApproval(string recoveryId,string policyId,string trusteeId,string incidentHash,uint256 policyVersion,uint256 policyEpoch)"
    );

    string private constant POLICY_ID = "hardening-policy";
    string private constant RECOVERY_ID = "hardening-recovery";
    string private constant INCIDENT = "hardening-incident";

    // (Alice AND Bob) OR (Carol AND Dave)
    bytes private constant PROGRAM = hex"0000000101020002000301020202";

    DeadDrop private deadDrop;
    address private alice;
    address private bob;
    address private carol;
    address private dave;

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

        deadDrop.registerPolicyWithProgram(POLICY_ID, keccak256("hardening-policy-hash"), wallets, PROGRAM, 0);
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

    function _approve(uint256 privateKey, string memory trusteeId) internal {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privateKey, _digest(trusteeId));
        deadDrop.submitApproval(RECOVERY_ID, POLICY_ID, trusteeId, INCIDENT, abi.encodePacked(r, s, v));
    }

    // ---- isPolicySatisfied -------------------------------------------------

    function testPolicySatisfiedIsFalseForSingleApproval() public {
        _approve(ALICE_KEY, "alice");
        require(!deadDrop.isPolicySatisfied(RECOVERY_ID), "SINGLE_APPROVAL_SATISFIED");
    }

    function testPolicySatisfiedIsFalseForCrossBranchApprovals() public {
        _approve(ALICE_KEY, "alice");
        _approve(CAROL_KEY, "carol");
        require(!deadDrop.isPolicySatisfied(RECOVERY_ID), "CROSS_BRANCH_SATISFIED");
    }

    function testPolicySatisfiedIsTrueForCompleteBranch() public {
        _approve(CAROL_KEY, "carol");
        _approve(DAVE_KEY, "dave");
        require(deadDrop.isPolicySatisfied(RECOVERY_ID), "BRANCH_NOT_SATISFIED");
    }

    function testPolicySatisfiedIsFalseForUnknownRecovery() public view {
        require(!deadDrop.isPolicySatisfied("does-not-exist"), "UNKNOWN_RECOVERY_SATISFIED");
    }

    function testPolicySatisfiedIsFalseAfterCancellation() public {
        _approve(ALICE_KEY, "alice");
        _approve(BOB_KEY, "bob");
        deadDrop.cancelRecovery(RECOVERY_ID);
        require(!deadDrop.isPolicySatisfied(RECOVERY_ID), "CANCELLED_SATISFIED");
    }

    // ---- request / execute authorisation ----------------------------------

    function testStrangerCannotRequestRecovery() public {
        vm.prank(address(0xBAD));
        (bool ok,) = address(deadDrop)
            .call(
                abi.encodeCall(
                    deadDrop.requestRecovery,
                    ("squatted-recovery", POLICY_ID, keccak256("x"), uint64(block.timestamp + 1 days))
                )
            );
        require(!ok, "STRANGER_REQUESTED_RECOVERY");
    }

    function testTrusteeCanRequestRecovery() public {
        vm.prank(alice);
        deadDrop.requestRecovery("trustee-recovery", POLICY_ID, keccak256("y"), uint64(block.timestamp + 1 days));
        (,, address requester,,,,,,,) = deadDrop.recoveries(keccak256(bytes("trustee-recovery")));
        require(requester == alice, "REQUESTER_NOT_RECORDED");
    }

    function testStrangerCannotChooseArtifactHash() public {
        _approve(ALICE_KEY, "alice");
        _approve(BOB_KEY, "bob");

        vm.prank(address(0xBAD));
        (bool ok,) = address(deadDrop)
            .call(abi.encodeCall(deadDrop.executeRecovery, (RECOVERY_ID, keccak256("attacker-artifact"))));
        require(!ok, "STRANGER_EXECUTED_RECOVERY");

        // The legitimate requester can still execute afterwards.
        deadDrop.executeRecovery(RECOVERY_ID, keccak256("real-artifact"));
        require(
            deadDrop.recoveryArtifactHashes(keccak256(bytes(RECOVERY_ID))) == keccak256("real-artifact"),
            "ARTIFACT_NOT_RECORDED"
        );
    }

    // ---- legacy epoch guard -------------------------------------------------

    function testLegacyEpochUpdateBlockedOnceAssetsExist() public {
        address[] memory wallets = new address[](1);
        wallets[0] = alice;
        deadDrop.registerPolicy("legacy-policy", keccak256("legacy-hash"), wallets, 1, 0);

        bytes32[] memory commitments = new bytes32[](1);
        commitments[0] = keccak256("share");
        deadDrop.registerAssetCommitments("legacy-asset", "legacy-policy", keccak256("asset"), 1, wallets, commitments);

        (bool ok,) = address(deadDrop)
            .call(abi.encodeCall(deadDrop.updateShareCommitments, ("legacy-policy", uint64(2), commitments)));
        require(!ok, "LEGACY_UPDATE_DESYNCED_EPOCHS");
    }
}
