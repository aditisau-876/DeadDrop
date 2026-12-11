
import { BrowserProvider, Contract } from "ethers";
import { authApiRequest } from "../authApi";

import type { PolicyNode } from "./policySharing";
import {
  createPolicyRotationRequest,
  type RotationTrustee,
} from "./shareRotation";

interface PolicyRotationDetails {
  id: string;
  epoch: number;
  version: number;
  active: boolean;
  trustee_ids: string[];
  policy_tree?: PolicyNode | null;
}

interface RotationAsset {
  id: string;
  policy_id: string;
  epoch: number;
  threshold: number;
}

interface RotationTrusteeRecord {
  id: string;
  name: string;
  public_key: string | null;
  active: boolean;
}

interface PreparedOnchainRotation {
  policy_id: string;
  chain_id: number;
  contract_address: string;
  contract_owner: string;
  previous_epoch: number;
  new_epoch: number;
  asset_ids: string[];
  trustee_wallets: string[];
  new_commitments: string[][];
  function_signature: string;
  message: string;
  attempt_id: string;
  attempt_status: "PREPARED" | "SUBMITTED" | "FINALIZED";
  transaction_hash?: string | null;
}

export interface PolicyRotationResult {
  policy_id: string;
  previous_epoch: number;
  new_epoch: number;
  new_policy_version: number;
  updated_asset_count: number;
  inserted_share_count: number;
  message: string;
  verified: boolean;
  idempotent?: boolean;
  attempt_id?: string;
  transaction_hash?: string;
  transaction?: {
    hash?: string;
    [key: string]: unknown;
  };
}

export interface RotatePolicyInput {
  recoveredAssetKeys: Map<string, Uint8Array>;
  recoveredShareFormats: Map<string, "flat" | "tree">;
  policyId: string;
}

const rotationContractAbi = [
  "function rotatePolicyAssetCommitments(string policyId,uint64 expectedEpoch,uint64 newEpoch,string[] assetIds,address[] trusteeWallets,bytes32[][] newCommitments)",
];

// Reuse the same encrypted envelopes if MetaMask rejects a request and
// the owner retries without reloading the page.
//
// This map contains encrypted share envelopes and commitments only.
// It never contains AES keys or plaintext Shamir shares.
const pendingRotationRequests = new Map<
  string,
  {
    expectedEpoch: number;
    request: Awaited<
      ReturnType<typeof createPolicyRotationRequest>
    >;
  }
>();

export async function rotatePolicyShares(
  input: RotatePolicyInput,
): Promise<PolicyRotationResult> {
  if (!input.policyId.trim()) {
    throw new Error("Policy ID is required.");
  }

  if (input.recoveredAssetKeys.size === 0) {
    throw new Error(
      "No recovered asset keys are available in this browser tab. Recover every asset under this policy first.",
    );
  }

  if (!window.ethereum) {
    throw new Error(
      "MetaMask was not detected. Connect the contract-owner wallet.",
    );
  }

  const policy = await authApiRequest<PolicyRotationDetails>(
    `/api/policies/${encodeURIComponent(input.policyId)}`,
  );

  if (!policy.active) {
    throw new Error("Inactive policies cannot rotate shares.");
  }

  if (!Number.isInteger(policy.epoch) || policy.epoch < 1) {
    throw new Error("The policy has an invalid epoch.");
  }

  if (
    !Array.isArray(policy.trustee_ids) ||
    policy.trustee_ids.length < 2 ||
    new Set(policy.trustee_ids).size !== policy.trustee_ids.length
  ) {
    throw new Error(
      "The policy must have at least two unique assigned trustees.",
    );
  }

  const [allAssets, allTrustees] = await Promise.all([
    authApiRequest<RotationAsset[]>("/api/assets"),
    authApiRequest<RotationTrusteeRecord[]>("/api/trustees"),
  ]);

  const assets = allAssets
    .filter((asset) => asset.policy_id === policy.id)
    .sort((a, b) => a.id.localeCompare(b.id));

  if (assets.length === 0) {
    throw new Error(
      "This policy has no protected assets to rotate.",
    );
  }

  for (const asset of assets) {
    if (asset.epoch !== policy.epoch) {
      throw new Error(
        `Asset ${asset.id} is at epoch ${asset.epoch}, but the policy is at epoch ${policy.epoch}. Resolve the epoch mismatch before rotation.`,
      );
    }

    if (
      !Number.isInteger(asset.threshold) ||
      asset.threshold < 1 ||
      asset.threshold > policy.trustee_ids.length
    ) {
      throw new Error(
        `Asset ${asset.id} has an invalid recovery threshold.`,
      );
    }
  }

  const assetIds = new Set(
    assets.map((asset) => asset.id),
  );

  for (const assetId of assetIds) {
    const key = input.recoveredAssetKeys.get(assetId);

    if (!(key instanceof Uint8Array) || key.length !== 32) {
      throw new Error(
        `A recovered 32-byte AES key is missing for asset ${assetId}. Recover every protected asset under this policy before rotating.`,
      );
    }
  }

  for (const suppliedId of input.recoveredAssetKeys.keys()) {
    if (!assetIds.has(suppliedId)) {
      throw new Error(
        `Unexpected recovered asset key supplied: ${suppliedId}.`,
      );
    }
  }

  const trusteeRecords = policy.trustee_ids.map(
    (trusteeId) => {
      const trustee = allTrustees.find(
        (item) => item.id === trusteeId,
      );

      if (!trustee) {
        throw new Error(
          `Assigned trustee ${trusteeId} could not be found.`,
        );
      }

      if (!trustee.active) {
        throw new Error(
          `Trustee ${trusteeId} is inactive.`,
        );
      }

      if (!trustee.public_key) {
        throw new Error(
          `Trustee ${trusteeId} has no registered X25519 public key.`,
        );
      }

      return {
        id: trustee.id,
        public_key: trustee.public_key,
      };
    },
  ) satisfies RotationTrustee[];

  // Reuse the same generated encrypted payload if the owner retries
  // after rejecting the MetaMask confirmation.
  let pendingRequest = pendingRotationRequests.get(policy.id);

  if (
    !pendingRequest ||
    pendingRequest.expectedEpoch !== policy.epoch
  ) {
    const generatedRequest = await createPolicyRotationRequest({
      expectedEpoch: policy.epoch,
      policyId: policy.id,
      trustees: trusteeRecords,
      policyTree: policy.policy_tree ?? null,
      assets: assets.map((asset) => {
        const shareFormat = input.recoveredShareFormats.get(asset.id);
        if (shareFormat !== "flat" && shareFormat !== "tree") {
          throw new Error(
            "The share format of a recovered asset is unknown. Recover the asset again before rotating.",
          );
        }
        return {
          assetId: asset.id,
          aesKeyBytes: input.recoveredAssetKeys.get(asset.id)!,
          threshold: asset.threshold,
          shareFormat,
        };
      }),
    });

    pendingRequest = {
      expectedEpoch: policy.epoch,
      request: generatedRequest,
    };

    pendingRotationRequests.set(
      policy.id,
      pendingRequest,
    );
  }

  const rotationRequest = pendingRequest.request;

  // Phase 1: backend validation and durable preparation.
  const prepared = await authApiRequest<PreparedOnchainRotation>(
    `/api/policies/${encodeURIComponent(policy.id)}/rotate-shares/onchain/prepare`,
    {
      method: "POST",
      body: JSON.stringify(rotationRequest),
    },
  );

  if (
    prepared.policy_id !== policy.id ||
    !prepared.attempt_id ||
    prepared.previous_epoch !== policy.epoch ||
    prepared.new_epoch !== policy.epoch + 1 ||
    prepared.function_signature !==
      "rotatePolicyAssetCommitments(string,uint64,uint64,string[],address[],bytes32[][])"
  ) {
    throw new Error(
      "The backend returned an invalid on-chain rotation payload.",
    );
  }

  if (
    prepared.asset_ids.length !== assets.length ||
    prepared.trustee_wallets.length !== trusteeRecords.length ||
    prepared.new_commitments.length !== assets.length ||
    prepared.new_commitments.some(
      (row) => row.length !== trusteeRecords.length,
    )
  ) {
    throw new Error(
      "The prepared on-chain commitment matrix is incomplete.",
    );
  }

  // Never submit a second transaction for an already submitted attempt.
  if (prepared.attempt_status === "SUBMITTED") {
    const knownHash = prepared.transaction_hash;

    if (
      knownHash &&
      /^0x[a-fA-F0-9]{64}$/.test(knownHash)
    ) {
      throw new Error(
        `This rotation was already submitted as ${knownHash}. Reconcile this exact transaction before doing anything else.`,
      );
    }

    throw new Error(
      "A rotation transaction is already marked as submitted. Check MetaMask Activity and reconcile its transaction hash before retrying.",
    );
  }

  const provider = new BrowserProvider(window.ethereum);
  const network = await provider.getNetwork();

  if (Number(network.chainId) !== prepared.chain_id) {
    throw new Error(
      `Switch MetaMask to chain ID ${prepared.chain_id} before rotating shares.`,
    );
  }

  const signer = await provider.getSigner();
  const signerAddress = await signer.getAddress();

  if (
    signerAddress.toLowerCase() !==
    prepared.contract_owner.toLowerCase()
  ) {
    throw new Error(
      `The connected wallet is not the DeadDrop contract owner. Connect ${prepared.contract_owner} in MetaMask.`,
    );
  }

  const contract = new Contract(
    prepared.contract_address,
    rotationContractAbi,
    signer,
  );

  // Phase 2: submit the exact prepared contract call.
  const transaction = await contract.rotatePolicyAssetCommitments(
    policy.id,
    prepared.previous_epoch,
    prepared.new_epoch,
    prepared.asset_ids,
    prepared.trustee_wallets,
    prepared.new_commitments,
  );

  // Record the hash immediately after MetaMask broadcasts the transaction.
  // If this API call fails, the unique PREPARED attempt remains available
  // as a safe fallback for exact calldata verification.
  let submissionRegistrationWarning = "";

  try {
    await authApiRequest(
      `/api/policies/${encodeURIComponent(policy.id)}/rotate-shares/onchain/submit`,
      {
        method: "POST",
        body: JSON.stringify({
          attempt_id: prepared.attempt_id,
          transaction_hash: transaction.hash,
        }),
      },
    );
  } catch (error) {
    submissionRegistrationWarning =
      error instanceof Error
        ? error.message
        : "Submission tracking failed.";
  }

  let receipt: Awaited<
    ReturnType<typeof transaction.wait>
  >;

  try {
    receipt = await transaction.wait();
  } catch (error) {
    const maybeReceipt = (
      error as { receipt?: { status?: number } } | null
    )?.receipt;

    if (
      maybeReceipt &&
      Number(maybeReceipt.status) === 0
    ) {
      let closeErrorMessage = "";

      try {
        await authApiRequest(
          `/api/policies/${encodeURIComponent(policy.id)}/rotate-shares/onchain/reverted`,
          {
            method: "POST",
            body: JSON.stringify({
              attempt_id: prepared.attempt_id,
              transaction_hash: transaction.hash,
            }),
          },
        );
      } catch (closeError) {
        closeErrorMessage =
          closeError instanceof Error
            ? closeError.message
            : "Unable to safely close the reverted attempt.";
      }

      if (!closeErrorMessage) {
        pendingRotationRequests.delete(policy.id);

        throw new Error(
          `The transaction ${transaction.hash} was confirmed reverted. The backend safely closed this attempt; you can prepare a fresh rotation.`,
        );
      }

      throw new Error(
        `The transaction ${transaction.hash} reverted, but the backend has not safely released the attempt: ${closeErrorMessage}. Do not prepare another rotation yet.`,
      );
    }

    const detail =
      error instanceof Error
        ? error.message
        : "Unknown receipt-wait error";

    throw new Error(
      `The rotation transaction was submitted as ${transaction.hash}, but its receipt could not be confirmed: ${detail}. Reconcile this exact transaction before attempting another rotation.${
        submissionRegistrationWarning
          ? ` Submission tracking warning: ${submissionRegistrationWarning}`
          : ""
      }`,
    );
  }

  if (!receipt || Number(receipt.status) !== 1) {
    if (
      receipt &&
      Number(receipt.status) === 0
    ) {
      let closeErrorMessage = "";

      try {
        await authApiRequest(
          `/api/policies/${encodeURIComponent(policy.id)}/rotate-shares/onchain/reverted`,
          {
            method: "POST",
            body: JSON.stringify({
              attempt_id: prepared.attempt_id,
              transaction_hash: transaction.hash,
            }),
          },
        );
      } catch (closeError) {
        closeErrorMessage =
          closeError instanceof Error
            ? closeError.message
            : "Unable to safely close the reverted attempt.";
      }

      if (!closeErrorMessage) {
        pendingRotationRequests.delete(policy.id);

        throw new Error(
          `The transaction ${transaction.hash} was confirmed reverted. The backend safely closed this attempt; you can prepare a fresh rotation.`,
        );
      }

      throw new Error(
        `The transaction ${transaction.hash} reverted, but the backend has not safely released the attempt: ${closeErrorMessage}. Do not prepare another rotation yet.`,
      );
    }

    throw new Error(
      `The on-chain rotation receipt could not be confirmed. Transaction hash: ${transaction.hash}`,
    );
  }

  // Phase 3: backend independently verifies the exact mined transaction.
  let result: PolicyRotationResult;

  try {
    result = await authApiRequest<PolicyRotationResult>(
      `/api/policies/${encodeURIComponent(policy.id)}/rotate-shares/onchain/finalize`,
      {
        method: "POST",
        body: JSON.stringify({
          ...rotationRequest,
          transaction_hash: transaction.hash,
        }),
      },
    );
  } catch (error) {
    const message =
      error instanceof Error
        ? error.message
        : "Unknown backend error";

    throw new Error(
      `The blockchain transaction succeeded (${transaction.hash}), but backend finalization failed: ${message}. Do not submit another rotation. Reconcile the database with the mined transaction first.`,
    );
  }

  if (
    result.policy_id !== policy.id ||
    result.previous_epoch !== policy.epoch ||
    result.new_epoch !== policy.epoch + 1 ||
    result.updated_asset_count !== assets.length ||
    result.inserted_share_count !==
      assets.length * trusteeRecords.length ||
    result.verified !== true
  ) {
    throw new Error(
      `The transaction was mined (${transaction.hash}), but the backend returned an unexpected verification result. Do not rotate again until this transaction is reconciled.`,
    );
  }

  pendingRotationRequests.delete(policy.id);

  return {
    ...result,
    transaction: {
      ...(result.transaction ?? {}),
      hash: transaction.hash,
    },
  };
}


export async function reconcilePolicyShares(
  policyId: string,
  transactionHash: string,
): Promise<PolicyRotationResult> {
  if (!policyId.trim()) {
    throw new Error(
      "Policy ID is required for reconciliation.",
    );
  }

  const normalizedHash = transactionHash.trim();

  if (!/^0x[a-fA-F0-9]{64}$/.test(normalizedHash)) {
    throw new Error(
      "Enter the complete 0x-prefixed 32-byte transaction hash from MetaMask.",
    );
  }

  let result: PolicyRotationResult & {
    idempotent?: boolean;
    transaction_hash?: string;
  };

  try {
    result = await authApiRequest<
      PolicyRotationResult & {
        idempotent?: boolean;
        transaction_hash?: string;
      }
    >(
      `/api/policies/${encodeURIComponent(policyId)}/rotate-shares/onchain/reconcile`,
      {
        method: "POST",
        body: JSON.stringify({
          transaction_hash: normalizedHash,
        }),
      },
    );
  } catch (reconcileError) {
    const originalMessage =
      reconcileError instanceof Error
        ? reconcileError.message
        : "The rotation transaction could not be reconciled.";

    // If normal reconciliation failed because the transaction reverted,
    // ask the backend whether it can safely close that exact attempt.
    try {
      const reverted = await authApiRequest<{
        status: string;
        safe_to_retry: boolean;
      }>(
        `/api/policies/${encodeURIComponent(policyId)}/rotate-shares/onchain/reverted`,
        {
          method: "POST",
          body: JSON.stringify({
            transaction_hash: normalizedHash,
          }),
        },
      );

      if (
        reverted.status === "REVERTED" &&
        reverted.safe_to_retry
      ) {
        pendingRotationRequests.delete(policyId);

        throw new Error(
          `Transaction ${normalizedHash} is confirmed reverted and the backend safely closed its attempt. It is now safe to prepare a fresh rotation.`,
        );
      }
    } catch (revertedError) {
      const revertedMessage =
        revertedError instanceof Error
          ? revertedError.message
          : "The transaction was not confirmed as safely reverted.";

      if (
        revertedMessage.includes(
          "safe to prepare a fresh rotation",
        )
      ) {
        throw revertedError;
      }

      throw new Error(
        `${originalMessage} Reverted-transaction check: ${revertedMessage}`,
      );
    }

    throw reconcileError;
  }

  if (
    result.policy_id !== policyId ||
    result.verified !== true ||
    !Number.isInteger(result.previous_epoch) ||
    !Number.isInteger(result.new_epoch) ||
    result.new_epoch !== result.previous_epoch + 1
  ) {
    throw new Error(
      "The backend did not confirm a valid finalized rotation. Do not submit another rotation.",
    );
  }

  return {
    ...result,
    transaction: {
      ...(result.transaction ?? {}),
      hash: result.transaction_hash ?? normalizedHash,
    },
  };
}
