// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title PolicyProgram
/// @notice Validates and evaluates postfix policy bytecode.
/// @dev LEAF: 0x00,index | AND: 0x01,count | OR: 0x02,count
///      THRESHOLD: 0x03,threshold,count
library PolicyProgram {
    uint8 internal constant LEAF = 0x00;
    uint8 internal constant AND = 0x01;
    uint8 internal constant OR = 0x02;
    uint8 internal constant THRESHOLD = 0x03;

    uint256 internal constant MAX_TRUSTEES = 16;
    uint256 internal constant MAX_PROGRAM_BYTES = 256;

    function validate(bytes memory program, uint256 trusteeCount_) internal pure {
        require(trusteeCount_ > 0 && trusteeCount_ <= MAX_TRUSTEES, "INVALID_TRUSTEE_COUNT");
        require(program.length > 0 && program.length <= MAX_PROGRAM_BYTES, "INVALID_PROGRAM_SIZE");

        uint256 offset;
        uint256 depth;
        uint256 referenced;

        while (offset < program.length) {
            uint8 opcode = uint8(program[offset]);
            offset++;

            if (opcode == LEAF) {
                require(offset < program.length, "TRUNCATED_LEAF");

                uint8 index = uint8(program[offset]);
                offset++;

                require(uint256(index) < trusteeCount_, "TRUSTEE_INDEX_OUT_OF_RANGE");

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

        uint256 expectedMask = (uint256(1) << trusteeCount_) - 1;
        require(referenced == expectedMask, "TRUSTEE_SET_MISMATCH");
    }

    function evaluate(bytes memory program, bool[] memory trusteeApprovals) internal pure returns (bool) {
        validate(program, trusteeApprovals.length);

        bool[256] memory stack;
        uint256 depth;
        uint256 offset;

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
            uint256 satisfied;

            for (uint256 i = start; i < depth; i++) {
                if (stack[i]) {
                    satisfied++;
                }
            }

            depth = start;
            stack[depth] = satisfied >= threshold;
            depth++;
        }

        return depth == 1 && stack[0];
    }
}

/// @title DeadDrop
/// @notice On-chain governance registry and recovery authorization state machine.
/// @dev The contract stores policy hashes, asset-scoped share commitments and
///      authorization metadata only. It never stores plaintext secrets or
///      encrypted shares.
contract DeadDrop {
    enum RecoveryState {
        None,
        Requested,
        Executed,
        Cancelled
    }

    struct Policy {
        bytes32 policyHash;
        uint64 version;
        uint64 epoch;
        uint64 timelockDuration;
        uint16 quorum;
        bool active;
    }

    struct Recovery {
        bytes32 policyKey;
        bytes32 incidentHash;
        address requester;
        uint64 policyVersion;
        uint64 policyEpoch;
        uint64 requestedAt;
        uint64 executeAfter;
        uint64 expiresAt;
        uint16 approvals;
        RecoveryState state;
    }

    address public owner;

    mapping(bytes32 => Policy) public policies;
    mapping(bytes32 => Recovery) public recoveries;
    mapping(bytes32 => bytes32) public recoveryArtifactHashes;
    mapping(bytes32 => mapping(address => bool)) public trustees;
    mapping(bytes32 => mapping(address => bool)) public approved;

    // Legacy policy-level commitments are retained for compatibility.
    mapping(bytes32 => bytes32[]) private commitments;

    mapping(bytes32 => uint256) public trusteeCount;

    // Number of assets registered for each policy.
    mapping(bytes32 => uint256) public policyAssetCount;

    struct AssetRecord {
        bytes32 policyKey;
        bytes32 assetHash;
        uint64 epoch;
        bool exists;
    }

    mapping(bytes32 => AssetRecord) public assets;
    mapping(bytes32 => mapping(address => bytes32)) private assetCommitments;

    // Composable policy program storage.
    mapping(bytes32 => bytes) private policyPrograms;
    mapping(bytes32 => mapping(uint8 => address)) public trusteeAtIndex;
    mapping(bytes32 => bytes32) public policyProgramHash;

    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    bytes32 private constant APPROVAL_TYPEHASH = keccak256(
        "RecoveryApproval(string recoveryId,string policyId,string trusteeId,string incidentHash,uint256 policyVersion,uint256 policyEpoch)"
    );

    bytes32 private constant NAME_HASH = keccak256("DeadDrop");
    bytes32 private constant VERSION_HASH = keccak256("1");

    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    event PolicyRegistered(bytes32 indexed policyKey, bytes32 policyHash, uint64 version, uint64 epoch);

    event PolicyProgramRegistered(bytes32 indexed policyKey, bytes32 indexed programHash, uint16 trusteeCount);

    event PolicyStatusChanged(bytes32 indexed policyKey, bool active);
    event ShareCommitmentsUpdated(bytes32 indexed policyKey, uint64 epoch);

    event AssetCommitmentsRegistered(
        bytes32 indexed assetKey, bytes32 indexed policyKey, bytes32 assetHash, uint64 epoch
    );

    event PolicyShareEpochRotated(bytes32 indexed policyKey, uint64 previousEpoch, uint64 newEpoch, uint256 assetCount);

    event AssetShareCommitmentsRotated(
        bytes32 indexed assetKey, bytes32 indexed policyKey, uint64 previousEpoch, uint64 newEpoch
    );

    event RecoveryRequested(
        bytes32 indexed recoveryKey,
        bytes32 indexed policyKey,
        address indexed requester,
        uint64 executeAfter,
        uint64 expiresAt
    );

    event ApprovalSubmitted(bytes32 indexed recoveryKey, address indexed trustee, uint16 approvals);

    event RecoveryExecuted(bytes32 indexed recoveryKey, bytes32 artifactHash);

    event RecoveryCancelled(bytes32 indexed recoveryKey, address indexed cancelledBy);

    modifier onlyOwner() {
        require(msg.sender == owner, "OWNER_ONLY");
        _;
    }

    constructor() {
        owner = msg.sender;
        emit OwnershipTransferred(address(0), msg.sender);
    }

    function transferOwnership(address newOwner) external onlyOwner {
        require(newOwner != address(0), "ZERO_OWNER");

        emit OwnershipTransferred(owner, newOwner);
        owner = newOwner;
    }

    // ---------------------------------------------------------------------
    // Legacy flat-quorum policy registration with policy-level commitments
    // ---------------------------------------------------------------------

    function registerPolicy(
        string calldata policyId,
        bytes32 policyHash,
        address[] calldata trusteeWallets,
        bytes32[] calldata shareCommitments,
        uint16 quorum,
        uint64 timelockDuration
    ) external onlyOwner {
        bytes32 key = keccak256(bytes(policyId));

        require(bytes(policyId).length > 0, "EMPTY_POLICY_ID");
        require(policies[key].policyHash == bytes32(0), "POLICY_EXISTS");
        require(policyHash != bytes32(0), "EMPTY_POLICY_HASH");
        require(trusteeWallets.length > 0, "NO_TRUSTEES");
        require(trusteeWallets.length == shareCommitments.length, "LENGTH_MISMATCH");
        require(quorum > 0 && quorum <= trusteeWallets.length, "INVALID_QUORUM");

        for (uint256 i = 0; i < trusteeWallets.length; i++) {
            address wallet = trusteeWallets[i];

            require(wallet != address(0), "ZERO_TRUSTEE");
            require(!trustees[key][wallet], "DUPLICATE_TRUSTEE");
            require(shareCommitments[i] != bytes32(0), "EMPTY_COMMITMENT");

            trustees[key][wallet] = true;
            commitments[key].push(shareCommitments[i]);
        }

        trusteeCount[key] = trusteeWallets.length;

        policies[key] = Policy({
            policyHash: policyHash,
            version: 1,
            epoch: 1,
            timelockDuration: timelockDuration,
            quorum: quorum,
            active: true
        });

        emit PolicyRegistered(key, policyHash, 1, 1);
    }

    // ---------------------------------------------------------------------
    // Legacy flat-quorum policy registration without initial commitments
    // ---------------------------------------------------------------------

    function registerPolicy(
        string calldata policyId,
        bytes32 policyHash,
        address[] calldata trusteeWallets,
        uint16 quorum,
        uint64 timelockDuration
    ) external onlyOwner {
        bytes32 key = keccak256(bytes(policyId));

        require(bytes(policyId).length > 0, "EMPTY_POLICY_ID");
        require(policies[key].policyHash == bytes32(0), "POLICY_EXISTS");
        require(policyHash != bytes32(0), "EMPTY_POLICY_HASH");
        require(trusteeWallets.length > 0, "NO_TRUSTEES");
        require(quorum > 0 && quorum <= trusteeWallets.length, "INVALID_QUORUM");

        for (uint256 i = 0; i < trusteeWallets.length; i++) {
            address wallet = trusteeWallets[i];

            require(wallet != address(0), "ZERO_TRUSTEE");
            require(!trustees[key][wallet], "DUPLICATE_TRUSTEE");

            trustees[key][wallet] = true;
        }

        trusteeCount[key] = trusteeWallets.length;

        policies[key] = Policy({
            policyHash: policyHash,
            version: 1,
            epoch: 1,
            timelockDuration: timelockDuration,
            quorum: quorum,
            active: true
        });

        emit PolicyRegistered(key, policyHash, 1, 1);
    }

    // ---------------------------------------------------------------------
    // Composable policy registration
    // ---------------------------------------------------------------------

    /// @notice Register a policy with a composable authorization program.
    /// @dev Trustee array order must match the LEAF indices in the program.
    function registerPolicyWithProgram(
        string calldata policyId,
        bytes32 policyHash,
        address[] calldata trusteeWallets,
        bytes calldata policyProgram,
        uint64 timelockDuration
    ) external onlyOwner {
        require(bytes(policyId).length > 0, "EMPTY_POLICY_ID");

        bytes32 key = keccak256(bytes(policyId));

        require(policies[key].policyHash == bytes32(0), "POLICY_EXISTS");
        require(policyHash != bytes32(0), "EMPTY_POLICY_HASH");
        require(trusteeWallets.length > 0, "NO_TRUSTEES");
        require(trusteeWallets.length <= 16, "TOO_MANY_TRUSTEES");

        for (uint256 i = 0; i < trusteeWallets.length; i++) {
            address wallet = trusteeWallets[i];

            require(wallet != address(0), "ZERO_TRUSTEE");
            require(!trustees[key][wallet], "DUPLICATE_TRUSTEE");

            trustees[key][wallet] = true;
            trusteeAtIndex[key][uint8(i)] = wallet;
        }

        // Validate before persisting the policy.
        PolicyProgram.validate(policyProgram, trusteeWallets.length);

        trusteeCount[key] = trusteeWallets.length;
        policyPrograms[key] = policyProgram;
        policyProgramHash[key] = keccak256(policyProgram);

        policies[key] = Policy({
            policyHash: policyHash, version: 1, epoch: 1, timelockDuration: timelockDuration, quorum: 1, active: true
        });

        emit PolicyRegistered(key, policyHash, 1, 1);

        emit PolicyProgramRegistered(key, keccak256(policyProgram), uint16(trusteeWallets.length));
    }

    function getPolicyProgram(string calldata policyId) external view returns (bytes memory) {
        return policyPrograms[keccak256(bytes(policyId))];
    }

    function hasPolicyProgram(string calldata policyId) external view returns (bool) {
        return policyPrograms[keccak256(bytes(policyId))].length > 0;
    }

    // ---------------------------------------------------------------------
    // Asset commitment registration
    // ---------------------------------------------------------------------

    function registerAssetCommitments(
        string calldata assetId,
        string calldata policyId,
        bytes32 assetHash,
        uint64 epoch,
        address[] calldata trusteeWallets,
        bytes32[] calldata shareCommitments
    ) external onlyOwner {
        require(bytes(assetId).length > 0, "EMPTY_ASSET_ID");

        bytes32 assetKey = keccak256(bytes(assetId));
        bytes32 policyKey = keccak256(bytes(policyId));

        Policy storage policy = policies[policyKey];

        require(policy.active, "POLICY_INACTIVE");
        require(!assets[assetKey].exists, "ASSET_EXISTS");
        require(assetHash != bytes32(0), "EMPTY_ASSET_HASH");
        require(epoch == policy.epoch, "EPOCH_MISMATCH");
        require(trusteeWallets.length == trusteeCount[policyKey], "TRUSTEE_COUNT_MISMATCH");
        require(trusteeWallets.length == shareCommitments.length, "LENGTH_MISMATCH");

        for (uint256 i = 0; i < trusteeWallets.length; i++) {
            address wallet = trusteeWallets[i];

            require(wallet != address(0), "ZERO_TRUSTEE");
            require(trustees[policyKey][wallet], "NOT_A_POLICY_TRUSTEE");
            require(assetCommitments[assetKey][wallet] == bytes32(0), "DUPLICATE_ASSET_TRUSTEE");
            require(shareCommitments[i] != bytes32(0), "EMPTY_COMMITMENT");

            for (uint256 j = 0; j < i; j++) {
                require(trusteeWallets[j] != wallet, "DUPLICATE_TRUSTEE");
            }

            assetCommitments[assetKey][wallet] = shareCommitments[i];
        }

        assets[assetKey] = AssetRecord({policyKey: policyKey, assetHash: assetHash, epoch: epoch, exists: true});

        policyAssetCount[policyKey] += 1;

        emit AssetCommitmentsRegistered(assetKey, policyKey, assetHash, epoch);
    }

    // ---------------------------------------------------------------------
    // Atomic asset share-commitment rotation
    // ---------------------------------------------------------------------

    function rotatePolicyAssetCommitments(
        string calldata policyId,
        uint64 expectedEpoch,
        uint64 newEpoch,
        string[] calldata assetIds,
        address[] calldata trusteeWallets,
        bytes32[][] calldata newCommitments
    ) external onlyOwner {
        bytes32 policyKey = keccak256(bytes(policyId));
        Policy storage policy = policies[policyKey];

        require(bytes(policyId).length > 0, "EMPTY_POLICY_ID");
        require(policy.active, "POLICY_INACTIVE");
        require(policy.epoch == expectedEpoch, "EPOCH_MISMATCH");
        require(expectedEpoch < type(uint64).max, "EPOCH_OVERFLOW");
        require(newEpoch == expectedEpoch + 1, "INVALID_NEW_EPOCH");
        require(assetIds.length > 0, "NO_ASSETS");
        require(assetIds.length == policyAssetCount[policyKey], "INCOMPLETE_ASSET_SET");
        require(assetIds.length == newCommitments.length, "ASSET_LENGTH_MISMATCH");
        require(trusteeWallets.length == trusteeCount[policyKey], "TRUSTEE_COUNT_MISMATCH");
        require(trusteeWallets.length > 0, "NO_TRUSTEES");

        // Verify the supplied trustee set.
        for (uint256 i = 0; i < trusteeWallets.length; i++) {
            address wallet = trusteeWallets[i];

            require(wallet != address(0), "ZERO_TRUSTEE");
            require(trustees[policyKey][wallet], "NOT_A_POLICY_TRUSTEE");

            for (uint256 j = 0; j < i; j++) {
                require(trusteeWallets[j] != wallet, "DUPLICATE_TRUSTEE");
            }
        }

        // Validate all assets and commitments before changing state.
        for (uint256 i = 0; i < assetIds.length; i++) {
            require(bytes(assetIds[i]).length > 0, "EMPTY_ASSET_ID");

            bytes32 assetKey = keccak256(bytes(assetIds[i]));
            AssetRecord storage asset = assets[assetKey];

            require(asset.exists, "ASSET_NOT_FOUND");
            require(asset.policyKey == policyKey, "ASSET_POLICY_MISMATCH");
            require(asset.epoch == expectedEpoch, "ASSET_EPOCH_MISMATCH");
            require(newCommitments[i].length == trusteeWallets.length, "COMMITMENT_COUNT_MISMATCH");

            for (uint256 j = 0; j < i; j++) {
                require(keccak256(bytes(assetIds[j])) != assetKey, "DUPLICATE_ASSET");
            }

            for (uint256 k = 0; k < newCommitments[i].length; k++) {
                require(newCommitments[i][k] != bytes32(0), "EMPTY_COMMITMENT");
            }
        }

        // All validation passed. Update every asset.
        for (uint256 i = 0; i < assetIds.length; i++) {
            bytes32 assetKey = keccak256(bytes(assetIds[i]));

            for (uint256 j = 0; j < trusteeWallets.length; j++) {
                assetCommitments[assetKey][trusteeWallets[j]] = newCommitments[i][j];
            }

            assets[assetKey].epoch = newEpoch;

            emit AssetShareCommitmentsRotated(assetKey, policyKey, expectedEpoch, newEpoch);
        }

        policy.epoch = newEpoch;
        policy.version += 1;

        emit PolicyShareEpochRotated(policyKey, expectedEpoch, newEpoch, assetIds.length);
    }

    function getAssetCommitment(string calldata assetId, address trusteeWallet) external view returns (bytes32) {
        return assetCommitments[keccak256(bytes(assetId))][trusteeWallet];
    }

    // ---------------------------------------------------------------------
    // Policy status and legacy commitment updates
    // ---------------------------------------------------------------------

    function setPolicyActive(string calldata policyId, bool active) external onlyOwner {
        bytes32 key = keccak256(bytes(policyId));

        require(policies[key].policyHash != bytes32(0), "POLICY_NOT_FOUND");

        policies[key].active = active;
        policies[key].version += 1;

        emit PolicyStatusChanged(key, active);
    }

    function updateShareCommitments(string calldata policyId, uint64 newEpoch, bytes32[] calldata newCommitments)
        external
        onlyOwner
    {
        bytes32 key = keccak256(bytes(policyId));
        Policy storage policy = policies[key];

        require(policy.active, "POLICY_INACTIVE");
        require(newEpoch > policy.epoch, "EPOCH_NOT_INCREASING");
        require(newCommitments.length == trusteeCount[key], "COMMITMENT_COUNT_MISMATCH");

        for (uint256 i = 0; i < newCommitments.length; i++) {
            require(newCommitments[i] != bytes32(0), "EMPTY_COMMITMENT");
        }

        delete commitments[key];

        for (uint256 i = 0; i < newCommitments.length; i++) {
            commitments[key].push(newCommitments[i]);
        }

        policy.epoch = newEpoch;
        policy.version += 1;

        emit ShareCommitmentsUpdated(key, newEpoch);
    }

    // ---------------------------------------------------------------------
    // Recovery request
    // ---------------------------------------------------------------------

    function requestRecovery(
        string calldata recoveryId,
        string calldata policyId,
        bytes32 incidentHash,
        uint64 expiresAt
    ) external {
        bytes32 recoveryKey = keccak256(bytes(recoveryId));
        bytes32 policyKey = keccak256(bytes(policyId));

        Policy storage policy = policies[policyKey];

        require(bytes(recoveryId).length > 0, "EMPTY_RECOVERY_ID");
        require(bytes(policyId).length > 0, "EMPTY_POLICY_ID");
        require(policy.active, "POLICY_INACTIVE");
        require(recoveries[recoveryKey].state == RecoveryState.None, "RECOVERY_EXISTS");
        require(incidentHash != bytes32(0), "EMPTY_INCIDENT_HASH");
        require(expiresAt > block.timestamp + policy.timelockDuration, "INVALID_EXPIRY");

        uint64 executeAfter = uint64(block.timestamp) + policy.timelockDuration;

        recoveries[recoveryKey] = Recovery({
            policyKey: policyKey,
            incidentHash: incidentHash,
            requester: msg.sender,
            policyVersion: policy.version,
            policyEpoch: policy.epoch,
            requestedAt: uint64(block.timestamp),
            executeAfter: executeAfter,
            expiresAt: expiresAt,
            approvals: 0,
            state: RecoveryState.Requested
        });

        emit RecoveryRequested(recoveryKey, policyKey, msg.sender, executeAfter, expiresAt);
    }

    // ---------------------------------------------------------------------
    // EIP-712 trustee approvals
    // ---------------------------------------------------------------------

    function submitApproval(
        string calldata recoveryId,
        string calldata policyId,
        string calldata trusteeId,
        string calldata incidentHash,
        bytes calldata signature
    ) external {
        bytes32 recoveryKey = keccak256(bytes(recoveryId));
        bytes32 policyKey = keccak256(bytes(policyId));

        Recovery storage recovery = recoveries[recoveryKey];
        Policy storage policy = policies[policyKey];

        require(recovery.state == RecoveryState.Requested, "NOT_PENDING");
        require(recovery.policyKey == policyKey, "POLICY_MISMATCH");
        require(block.timestamp < recovery.expiresAt, "RECOVERY_EXPIRED");
        require(policy.active, "POLICY_INACTIVE");
        require(policy.version == recovery.policyVersion && policy.epoch == recovery.policyEpoch, "POLICY_CHANGED");
        require(keccak256(bytes(incidentHash)) == recovery.incidentHash, "INCIDENT_MISMATCH");

        bytes32 digest = _approvalDigest(
            recoveryId, policyId, trusteeId, incidentHash, recovery.policyVersion, recovery.policyEpoch
        );

        address signer = _recover(digest, signature);

        require(signer != address(0) && trustees[policyKey][signer], "NOT_A_TRUSTEE");
        require(!approved[recoveryKey][signer], "ALREADY_APPROVED");

        approved[recoveryKey][signer] = true;
        recovery.approvals += 1;

        emit ApprovalSubmitted(recoveryKey, signer, recovery.approvals);
    }

    // ---------------------------------------------------------------------
    // Recovery cancellation and execution
    // ---------------------------------------------------------------------

    function cancelRecovery(string calldata recoveryId) external {
        bytes32 key = keccak256(bytes(recoveryId));
        Recovery storage recovery = recoveries[key];

        require(recovery.state == RecoveryState.Requested, "NOT_PENDING");
        require(msg.sender == recovery.requester || msg.sender == owner, "NOT_AUTHORIZED");

        recovery.state = RecoveryState.Cancelled;

        emit RecoveryCancelled(key, msg.sender);
    }

    function executeRecovery(string calldata recoveryId, bytes32 artifactHash) external {
        bytes32 key = keccak256(bytes(recoveryId));

        Recovery storage recovery = recoveries[key];
        Policy storage policy = policies[recovery.policyKey];

        require(recovery.state == RecoveryState.Requested, "NOT_PENDING");
        require(block.timestamp >= recovery.executeAfter, "TIMELOCK_ACTIVE");
        require(block.timestamp < recovery.expiresAt, "RECOVERY_EXPIRED");
        require(policy.active, "POLICY_INACTIVE");
        require(policy.version == recovery.policyVersion && policy.epoch == recovery.policyEpoch, "POLICY_CHANGED");

        bytes memory program = policyPrograms[recovery.policyKey];

        if (program.length > 0) {
            uint256 count = trusteeCount[recovery.policyKey];
            bool[] memory trusteeApprovals = new bool[](count);

            for (uint256 i = 0; i < count; i++) {
                address wallet = trusteeAtIndex[recovery.policyKey][uint8(i)];

                trusteeApprovals[i] = approved[key][wallet];
            }

            require(PolicyProgram.evaluate(program, trusteeApprovals), "POLICY_NOT_SATISFIED");
        } else {
            // Compatibility for legacy flat-quorum policies.
            require(recovery.approvals >= policy.quorum, "QUORUM_NOT_MET");
        }

        require(artifactHash != bytes32(0), "EMPTY_ARTIFACT_HASH");

        recovery.state = RecoveryState.Executed;
        recoveryArtifactHashes[key] = artifactHash;

        emit RecoveryExecuted(key, artifactHash);
    }

    // ---------------------------------------------------------------------
    // Read helpers
    // ---------------------------------------------------------------------

    function getCommitments(string calldata policyId) external view returns (bytes32[] memory) {
        return commitments[keccak256(bytes(policyId))];
    }

    // ---------------------------------------------------------------------
    // Internal signature helpers
    // ---------------------------------------------------------------------

    function _approvalDigest(
        string calldata recoveryId,
        string calldata policyId,
        string calldata trusteeId,
        string calldata incidentHash,
        uint256 policyVersion,
        uint256 policyEpoch
    ) private view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                APPROVAL_TYPEHASH,
                keccak256(bytes(recoveryId)),
                keccak256(bytes(policyId)),
                keccak256(bytes(trusteeId)),
                keccak256(bytes(incidentHash)),
                policyVersion,
                policyEpoch
            )
        );

        bytes32 domainSeparator =
            keccak256(abi.encode(DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this)));

        return keccak256(abi.encodePacked("\x19\x01", domainSeparator, structHash));
    }

    function _recover(bytes32 digest, bytes calldata signature) private pure returns (address) {
        require(signature.length == 65, "BAD_SIGNATURE_LENGTH");

        bytes32 r;
        bytes32 s;
        uint8 v;

        assembly {
            r := calldataload(signature.offset)
            s := calldataload(add(signature.offset, 32))
            v := byte(0, calldataload(add(signature.offset, 64)))
        }

        if (v < 27) {
            v += 27;
        }

        if (v != 27 && v != 28) {
            return address(0);
        }

        // Reject malleable signatures (s must be in lower half-order).
        if (uint256(s) > 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0) {
            return address(0);
        }

        return ecrecover(digest, v, r, s);
    }
}
