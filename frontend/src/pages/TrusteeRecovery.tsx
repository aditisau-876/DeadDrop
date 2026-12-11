import { useCallback, useEffect, useState } from "react";
import { BrowserProvider, Contract, hexlify, randomBytes } from "ethers";
import { Page } from "../components/Page";
import { authApiRequest } from "../lib/authApi";

const recoveryContractAbi = [
  "function requestRecovery(string recoveryId,string policyId,bytes32 incidentHash,uint64 expiresAt)",
];

interface EligibleAsset {
  asset_id: string;
  asset_name: string;
  policy_id: string;
  policy_name: string;
  epoch: number;
  has_current_share: boolean;
  eligible: boolean;
  reasons: string[];
  active_recoveries: number;
}

interface EligibilityResponse {
  trustee: { id: string; name: string; wallet_address: string | null; wallet_registered: boolean };
  limits: { max_requests_per_24h: number; requests_last_24h: number; max_active_per_policy: number };
  assets: EligibleAsset[];
}

interface CreatedRecovery {
  id: string;
  status: string;
}

interface RegistrationPayload {
  recovery_id: string;
  policy_id: string;
  incident_hash: string;
  expires_at: number;
  chain_id: number;
  contract_address: string;
}

interface Verification {
  verified: boolean;
}

/**
 * Each stage is shown separately and "verified" is reached ONLY after the backend has
 * independently verified the mined transaction (sender, chain, contract, recovery, asset, state).
 */
type Stage =
  | { name: "idle" }
  | { name: "creating" }
  | { name: "awaiting_wallet"; recoveryId: string }
  | { name: "mining"; recoveryId: string; hash: string }
  | { name: "verifying"; recoveryId: string; hash: string }
  | { name: "verified"; recoveryId: string; hash: string }
  | { name: "failed_before_record"; message: string }
  | { name: "failed_after_record"; recoveryId: string; message: string };

export function TrusteeRecovery() {
  const [data, setData] = useState<EligibilityResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [selectedAssetId, setSelectedAssetId] = useState("");
  const [reason, setReason] = useState("");
  const [stage, setStage] = useState<Stage>({ name: "idle" });

  const load = useCallback(async () => {
    setLoadError("");
    try {
      setData(await authApiRequest<EligibilityResponse>("/api/recovery/trustee/eligible-assets"));
    } catch (err) {
      setData(null);
      setLoadError(err instanceof Error ? err.message : "Unable to load your recovery eligibility.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const selected = data?.assets.find((item) => item.asset_id === selectedAssetId) ?? null;
  const busy = ["creating", "awaiting_wallet", "mining", "verifying"].includes(stage.name);
  const canSubmit = !!selected && selected.eligible && reason.trim().length > 0 && !busy;

  /** Steps 2-4: wallet transaction, mining and independent backend verification. */
  async function registerOnChain(recoveryId: string) {
    setStage({ name: "awaiting_wallet", recoveryId });
    try {
      if (!window.ethereum) throw new Error("MetaMask was not detected.");

      const payload = await authApiRequest<RegistrationPayload>(
        `/api/blockchain/registration/recoveries/${encodeURIComponent(recoveryId)}`,
      );

      const provider = new BrowserProvider(window.ethereum);
      const network = await provider.getNetwork();
      if (Number(network.chainId) !== payload.chain_id) {
        throw new Error(`Switch your wallet to chain ID ${payload.chain_id}.`);
      }

      const signer = await provider.getSigner();
      const registered = data?.trustee.wallet_address?.toLowerCase();
      if (!registered || (await signer.getAddress()).toLowerCase() !== registered) {
        throw new Error("The connected wallet is not your registered trustee wallet. Switch accounts and retry.");
      }

      const contract = new Contract(payload.contract_address, recoveryContractAbi, signer);
      const tx = await contract.requestRecovery(
        payload.recovery_id,
        payload.policy_id,
        payload.incident_hash,
        payload.expires_at,
      );

      setStage({ name: "mining", recoveryId, hash: tx.hash });
      const receipt = await tx.wait();
      if (!receipt || receipt.status !== 1) {
        throw new Error("The on-chain transaction failed. The request exists only in the database.");
      }

      setStage({ name: "verifying", recoveryId, hash: tx.hash });
      const verification = await authApiRequest<Verification>(
        `/api/blockchain/registration/recoveries/${encodeURIComponent(recoveryId)}/verify`,
        { method: "POST", body: JSON.stringify({ transaction_hash: tx.hash }) },
      );
      if (!verification.verified) {
        throw new Error("The transaction was mined, but the backend could not verify it.");
      }

      setStage({ name: "verified", recoveryId, hash: tx.hash });
      void load();
    } catch (err) {
      setStage({
        name: "failed_after_record",
        recoveryId,
        message: err instanceof Error ? err.message : "On-chain registration failed.",
      });
    }
  }

  async function handleRequest() {
    if (!selected || !canSubmit) return;
    setStage({ name: "creating" });

    let created: CreatedRecovery;
    try {
      created = await authApiRequest<CreatedRecovery>("/api/recovery", {
        method: "POST",
        body: JSON.stringify({
          policy_id: selected.policy_id,
          asset_id: selected.asset_id,
          reason: reason.trim(),
          // Only a nonce: the backend turns it into a commitment to this recovery and asset.
          incident_hash: hexlify(randomBytes(32)),
        }),
      });
    } catch (err) {
      setStage({
        name: "failed_before_record",
        message: err instanceof Error ? err.message : "The request was rejected.",
      });
      void load(); // eligibility may have changed (limits, epoch, membership)
      return;
    }

    await registerOnChain(created.id);
  }

  return (
    <Page
      title="Request Recovery"
      sub="TRUSTEE-INITIATED RECOVERY / ELIGIBILITY / ON-CHAIN REGISTRATION"
      lede="If the owner cannot act, an eligible trustee can open a recovery for one asset. Nothing is released until the policy's trustees approve and the timelock passes."
    >
      {loading && <section className="card"><p className="muted">Loading your eligibility…</p></section>}

      {loadError && (
        <div className="auth-error" role="alert">
          {loadError}
        </div>
      )}

      {data && (
        <>
          <section className="card">
            <small className="eyebrow">YOUR TRUSTEE RECORD</small>
            <div className="row">
              <span>Trustee</span>
              <strong>{data.trustee.name}</strong>
            </div>
            <div className="row">
              <span>Registered wallet</span>
              <strong>{data.trustee.wallet_address ?? "None — ask the owner to register your wallet"}</strong>
            </div>
            <div className="row">
              <span>Requests in the last 24 hours</span>
              <strong>
                {data.limits.requests_last_24h} / {data.limits.max_requests_per_24h}
              </strong>
            </div>
          </section>

          <section className="card">
            <small className="eyebrow">PROTECTED ASSETS YOU CAN SEE</small>
            {data.assets.length === 0 ? (
              <p className="muted">No protected assets exist under policies you belong to.</p>
            ) : (
              <div className="policy-trustee-list" role="radiogroup" aria-label="Asset">
                {data.assets.map((item) => (
                  <label
                    key={item.asset_id}
                    className="policy-trustee-option"
                    style={item.eligible ? undefined : { opacity: 0.8 }}
                  >
                    <input
                      type="radio"
                      name="asset"
                      value={item.asset_id}
                      checked={selectedAssetId === item.asset_id}
                      onChange={() => setSelectedAssetId(item.asset_id)}
                      disabled={busy}
                    />
                    <span>
                      <strong>{item.asset_name}</strong>
                      <small className="block-muted">
                        Policy: {item.policy_name} · epoch {item.epoch} · current-epoch share:{" "}
                        {item.has_current_share ? "available" : "NOT available"} · active recoveries:{" "}
                        {item.active_recoveries}
                      </small>
                      {item.eligible ? (
                        <small className="block-muted">Eligible to request recovery.</small>
                      ) : (
                        <small className="block-muted danger-text">
                          Not eligible: {item.reasons.join(" ")}
                        </small>
                      )}
                    </span>
                  </label>
                ))}
              </div>
            )}
          </section>

          <section className="card">
            <small className="eyebrow">REQUEST</small>
            <div className="admin-form">
              <label>
                Reason (recorded on the request and visible to the other trustees)
                <textarea
                  value={reason}
                  maxLength={500}
                  onChange={(event) => setReason(event.target.value)}
                  disabled={busy}
                />
              </label>
              <button type="button" disabled={!canSubmit} onClick={() => void handleRequest()}>
                {busy ? "WORKING…" : "REQUEST RECOVERY"}
              </button>
            </div>

            <StagePanel
              stage={stage}
              onRetry={(recoveryId) => void registerOnChain(recoveryId)}
            />
          </section>
        </>
      )}
    </Page>
  );
}

function StagePanel({ stage, onRetry }: { stage: Stage; onRetry: (recoveryId: string) => void }) {
  switch (stage.name) {
    case "idle":
      return null;
    case "creating":
      return <p className="muted">Step 1 of 3 — creating the request record…</p>;
    case "awaiting_wallet":
      return (
        <p className="muted">
          Step 2 of 3 — confirm the transaction in your wallet. The request exists in the database but is NOT yet on-chain.
        </p>
      );
    case "mining":
      return (
        <p className="muted">
          Step 2 of 3 — transaction submitted ({stage.hash}); waiting for it to be mined. Not yet verified.
        </p>
      );
    case "verifying":
      return <p className="muted">Step 3 of 3 — the backend is verifying the mined transaction…</p>;
    case "verified":
      return (
        <div className="admin-success" role="status">
          Recovery {stage.recoveryId} is registered on-chain and verified by the backend (transaction {stage.hash}).
          The other trustees can now review and approve it.
        </div>
      );
    case "failed_before_record":
      return (
        <div className="auth-error" role="alert">
          The request was not created: {stage.message}
        </div>
      );
    case "failed_after_record":
      return (
        <div className="auth-error" role="alert">
          <p>{stage.message}</p>
          <p>
            Recovery {stage.recoveryId} exists in the database only. It is not authorised on-chain and cannot release
            anything. You can retry the on-chain step without creating a duplicate.
          </p>
          <button type="button" onClick={() => onRetry(stage.recoveryId)}>
            RETRY ON-CHAIN STEP
          </button>
        </div>
      );
  }
}
