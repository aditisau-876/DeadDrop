import { PolicyBuilder } from "../components/PolicyBuilder";
import type { PolicyNode } from "../lib/crypto/policySharing";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { BrowserProvider, Contract } from "ethers";
import { Page } from "../components/Page";
import { authApiRequest } from "../lib/authApi";

interface PolicyItem {
  id: string;
  name: string;
  description: string | null;
  policy_expression: string;
  policy_tree: Record<string, unknown> | null;
  trustee_ids: string[];
  version: number;
  epoch: number;
  active: boolean;
  expiry_seconds: number | null;
  timelock_seconds: number | null;
}

interface TrusteeItem {
  id: string;
  name: string;
  role: string;
  wallet_address: string | null;
  active: boolean;
}

interface PolicyRegistrationPayload {
  policy_id: string;
  policy_hash: string;
  trustee_wallets: string[];
  policy_program: string;
  policy_program_hash: string;
  timelock_seconds: number;
  chain_id: number;
  contract_address: string;
  contract_owner: string;
}

const registrationAbi = [
  "function registerPolicyWithProgram(string policyId, bytes32 policyHash, address[] trusteeWallets, bytes policyProgram, uint64 timelockDuration)",
];

export function Policies() {
  const [policies, setPolicies] = useState<PolicyItem[]>([]);
  const [trustees, setTrustees] = useState<TrusteeItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [selectedTrustees, setSelectedTrustees] = useState<string[]>([]);
  const [threshold, setThreshold] = useState(2);
  const [useCustomTree, setUseCustomTree] = useState(false);
  const [customTreeJson, setCustomTreeJson] = useState("");
  const [builderTree, setBuilderTree] = useState<PolicyNode>({ type: "AND", children: [] });
  const [timelock, setTimelock] = useState(86400);
  const [expiry, setExpiry] = useState(604800);

  const loadData = useCallback(async () => {
    const [policyItems, trusteeItems] = await Promise.all([
      authApiRequest<PolicyItem[]>("/api/policies"),
      authApiRequest<TrusteeItem[]>("/api/trustees"),
    ]);
    setPolicies(policyItems);
    setTrustees(trusteeItems);
  }, []);

  useEffect(() => {
    let mounted = true;
    Promise.all([
      authApiRequest<PolicyItem[]>("/api/policies"),
      authApiRequest<TrusteeItem[]>("/api/trustees"),
    ])
      .then(([policyItems, trusteeItems]) => {
        if (!mounted) return;
        setPolicies(policyItems);
        setTrustees(trusteeItems);
      })
      .catch((err: unknown) => {
        if (mounted) setError(err instanceof Error ? err.message : "Unable to load policy data.");
      })
      .finally(() => { if (mounted) setLoading(false); });
    return () => { mounted = false; };
  }, []);

  // Keep the visual builder in sync with the selected trustees: drop removed
  // trustees and (re)seed the tree when the selection changes while it is empty.
  useEffect(() => {
    if (!useCustomTree) return;
    setBuilderTree((current) => {
      const pruneTree = (node: PolicyNode): PolicyNode | null => {
        if (node.type === "LEAF") return selectedTrustees.includes(node.trustee_id) ? node : null;
        const children = node.children.map(pruneTree).filter((c): c is PolicyNode => c !== null);
        if (children.length === 0) return null;
        return node.type === "THRESHOLD"
          ? { ...node, children, threshold: Math.min(node.threshold, children.length) }
          : { ...node, children };
      };
      const pruned = pruneTree(current) ?? { type: "AND" as const, children: [] };
      const present = new Set<string>();
      const walk = (n: PolicyNode) => (n.type === "LEAF" ? present.add(n.trustee_id) : n.children.forEach(walk));
      walk(pruned);
      const missing = selectedTrustees.filter((id) => !present.has(id));
      const next: PolicyNode =
        pruned.type === "LEAF" ? pruned : { ...pruned, children: [...pruned.children, ...missing.map((id) => ({ type: "LEAF" as const, trustee_id: id }))] };
      setCustomTreeJson(JSON.stringify(next));
      return next;
    });
  }, [selectedTrustees, useCustomTree]);

  function toggleTrustee(id: string) {
    setSelectedTrustees((current) => current.includes(id)
      ? current.filter((item) => item !== id)
      : [...current, id]);
  }

  async function createPolicy(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setSuccess("");
    if (selectedTrustees.length < 2) {
      setError("Select at least two active trustees.");
      return;
    }
    let policyTree: Record<string, unknown>;
    let expression: string;

    if (useCustomTree) {
      try {
        const parsed: unknown = JSON.parse(customTreeJson);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          throw new Error("The policy tree must be a JSON object.");
        }
        policyTree = parsed as Record<string, unknown>;
        expression = "Custom composable AND / OR / THRESHOLD policy";
      } catch (parseError) {
        setError(parseError instanceof Error ? parseError.message : "Invalid policy tree JSON.");
        return;
      }
    } else {
      if (threshold < 1 || threshold > selectedTrustees.length) {
        setError("The approval threshold must be between 1 and the selected trustee count.");
        return;
      }
      const children = selectedTrustees.map((trustee_id) => ({ type: "LEAF", trustee_id }));
      policyTree = { type: "THRESHOLD", threshold, children };
      expression = `${threshold}-of-${selectedTrustees.length} trustees`;
    }

    setBusy(true);
    try {
      await authApiRequest<PolicyItem>("/api/policies", {
        method: "POST",
        body: JSON.stringify({
          name: name.trim(),
          description: description.trim() || null,
          policy_expression: expression,
          policy_tree: policyTree,
          trustee_ids: selectedTrustees,
          timelock_seconds: timelock,
          expiry_seconds: expiry > 0 ? expiry : null,
        }),
      });
      setName("");
      setDescription("");
      setSelectedTrustees([]);
      setThreshold(2);
      setUseCustomTree(false);
      setCustomTreeJson("");
      setTimelock(86400);
      setExpiry(604800);
      await loadData();
      setSuccess("Policy created in the database. Register it on-chain using its Register button below.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Policy creation failed.");
    } finally {
      setBusy(false);
    }
  }

  async function registerPolicy(policy: PolicyItem) {
    setError("");
    setSuccess("");
    setBusy(true);
    try {
      if (!window.ethereum) throw new Error("MetaMask was not detected.");
      const payload = await authApiRequest<PolicyRegistrationPayload>(`/api/blockchain/registration/policies/${encodeURIComponent(policy.id)}`);
      const provider = new BrowserProvider(window.ethereum);
      const network = await provider.getNetwork();
      if (Number(network.chainId) !== payload.chain_id) {
        throw new Error(`Switch MetaMask to chain ID ${payload.chain_id} before registering.`);
      }
      const signer = await provider.getSigner();
      const signerAddress = await signer.getAddress();
      if (signerAddress.toLowerCase() !== payload.contract_owner.toLowerCase()) {
        throw new Error(`Use the contract owner wallet ${payload.contract_owner} to register policies.`);
      }
      const contract = new Contract(payload.contract_address, registrationAbi, signer);
      const tx = await contract.registerPolicyWithProgram(
        payload.policy_id,
        payload.policy_hash,
        payload.trustee_wallets,
        payload.policy_program,
        payload.timelock_seconds,
      );
      setSuccess(`Registration transaction submitted: ${tx.hash}. Waiting for confirmation…`);
      const receipt = await tx.wait();
      if (!receipt || receipt.status !== 1) throw new Error("The policy registration transaction failed on-chain.");
      const verified = await authApiRequest<{ verified: boolean }>(
        `/api/blockchain/registration/policies/${encodeURIComponent(policy.id)}/verify`,
        { method: "POST", body: JSON.stringify({ transaction_hash: tx.hash }) },
      );
      if (!verified.verified) throw new Error("The transaction was mined, but backend verification did not pass.");
      setSuccess(`Policy ${policy.name} is registered and verified on-chain. Transaction: ${tx.hash}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Policy registration failed.");
    } finally {
      setBusy(false);
    }
  }

  const activeTrustees = trustees.filter((item) => item.active);

  return (
    <Page title="Recovery Policies" sub="POLICY GOVERNANCE / ACCESS STRUCTURES" lede="Describe exactly who may authorise recovery. The same rule is enforced by the contract and, through share splitting, by the cryptography.">
      {error && <div className="auth-error" role="alert">{error}</div>}
      {success && <div className="admin-success" role="status">{success}</div>}

      <section className="card">
        <small className="eyebrow">POLICY CONFIGURATION</small>
        <h3>Create recovery policy</h3>
        <p className="muted">Create a simple threshold policy, or compose a nested policy visually. The contract enforces the compiled AND / OR / threshold program, and the encryption key is split along the same tree.</p>
        <form className="admin-form" onSubmit={createPolicy}>
          <label>Policy name<input required maxLength={120} value={name} onChange={(event) => setName(event.target.value)} placeholder="Personal vault recovery" /></label>
          <label>Description<textarea rows={3} value={description} onChange={(event) => setDescription(event.target.value)} /></label>
          <div>
            <label>Assign active trustees</label>
            <div className="policy-trustee-list">
              {activeTrustees.map((trustee) => (
                <label className="policy-trustee-option" key={trustee.id}>
                  <input type="checkbox" checked={selectedTrustees.includes(trustee.id)} disabled={!selectedTrustees.includes(trustee.id) && selectedTrustees.length >= 16} onChange={() => toggleTrustee(trustee.id)} />
                  <span><strong>{trustee.name}</strong><small className="block-muted">{trustee.role}{trustee.wallet_address ? ` · ${trustee.wallet_address.slice(0, 8)}…` : " · Wallet address required for on-chain registration"}</small></span>
                </label>
              ))}
              {activeTrustees.length === 0 && <p className="muted">Create active trustee records in Administration first.</p>}
            </div>
          </div>
          <label className="policy-trustee-option">
            <input type="checkbox" checked={useCustomTree} onChange={(event) => setUseCustomTree(event.target.checked)} />
            <span><strong>Build a nested policy visually</strong><small className="block-muted">For combinations such as (A AND B) OR (2-of-3 C, D, E). Each trustee can appear once.</small></span>
          </label>
          {useCustomTree ? (
            <>
              <PolicyBuilder
                trustees={selectedTrustees.map((id) => ({ id, name: activeTrustees.find((item) => item.id === id)?.name ?? "Trustee" }))}
                tree={builderTree}
                onChange={(tree) => { setBuilderTree(tree); setCustomTreeJson(JSON.stringify(tree)); }}
              />
            </>
          ) : (
            <label>Required approvals<input type="number" min={1} max={Math.max(1, selectedTrustees.length)} value={threshold} onChange={(event) => setThreshold(Number(event.target.value))} /></label>
          )}
          <label>Recovery timelock (seconds)<input type="number" min={0} value={timelock} onChange={(event) => setTimelock(Number(event.target.value))} /></label>
          <label>Recovery expiry (seconds; 0 = no expiry)<input type="number" min={0} value={expiry} onChange={(event) => setExpiry(Number(event.target.value))} /></label>
          <button type="submit" disabled={busy || activeTrustees.length < 2}>{busy ? "PLEASE WAIT…" : "CREATE POLICY"}</button>
        </form>
      </section>

      <section>
        <div className="section-heading"><div><small className="eyebrow">POLICY REGISTRY</small><h3>Existing policies</h3></div><span>{policies.length} total</span></div>
        {loading ? <section className="card">Loading policies…</section> : policies.length === 0 ? (
          <section className="card"><h3>No recovery policies yet</h3><p className="muted">Create your first recovery policy above.</p></section>
        ) : policies.map((policy) => (
          <section className="card policy-card" key={policy.id}>
            <div className="section-heading">
              <div><small className="eyebrow">POLICY · VERSION {policy.version}</small><h3>{policy.name}</h3></div>
              <span className={policy.active ? "ok" : "warning-status"}>{policy.active ? "ACTIVE" : "INACTIVE"}</span>
            </div>
            {policy.description && <p>{policy.description}</p>}
            <div className="tree">{policy.policy_expression}</div>
            <div className="row"><span>Trustees assigned</span><strong>{policy.trustee_ids.length}</strong></div>
            <div className="row"><span>Current epoch</span><strong>{policy.epoch}</strong></div>
            <div className="row"><span>Timelock</span><strong>{policy.timelock_seconds == null ? "Not configured" : `${policy.timelock_seconds} seconds`}</strong></div>
            <div className="row"><span>Expiry</span><strong>{policy.expiry_seconds == null ? "Not configured" : `${policy.expiry_seconds} seconds`}</strong></div>
            <small className="block-muted">Policy ID: {policy.id}</small>
            {policy.active && <button type="button" disabled={busy} onClick={() => void registerPolicy(policy)}>REGISTER POLICY ON-CHAIN</button>}
          </section>
        ))}
      </section>
    </Page>
  );
}
