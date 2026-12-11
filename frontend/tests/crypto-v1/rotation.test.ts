/**
 * V1 share rotation (client side): new epoch generation, format preservation, old-epoch
 * rejection and mixed-epoch rejection. The AES key (and therefore the asset ciphertext) is unchanged.
 */
import test from "node:test";
import assert from "node:assert/strict";

import {
  createProtectedAssetBundle,
  decryptProtectedAsset,
  decryptTrusteeShare,
  reconstructSecretFromShares,
} from "../../src/lib/crypto/recovery.js";
import { createPolicyRotationRequest } from "../../src/lib/crypto/shareRotation.js";
import { isTreeShare, reconstructSecretByPolicy, type PolicyNode } from "../../src/lib/crypto/policySharing.js";

const b64 = (bytes: Uint8Array): string => btoa(String.fromCharCode(...bytes));
const leaf = (id: string): PolicyNode => ({ type: "LEAF", trustee_id: id });
const POLICY = "pol";

async function makeTrustee(id: string) {
  const pair = (await crypto.subtle.generateKey({ name: "X25519" } as AlgorithmIdentifier, true, ["deriveBits"])) as CryptoKeyPair;
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  return { id, name: id, public_key: b64(pub), privateKey: b64(pkcs8.slice(pkcs8.length - 32)) };
}

async function open(trustee: { id: string; privateKey: string }, encrypted: string, epoch: number) {
  return (await decryptTrusteeShare(encrypted, trustee.privateKey, { policyId: POLICY, trusteeId: trustee.id, epoch })).value;
}

test("rotation preserves each asset's format, advances the epoch and never changes the key", async () => {
  const ids = ["a", "b", "c", "d"];
  const trustees = await Promise.all(ids.map(makeTrustee));
  const tree: PolicyNode = { type: "OR", children: [{ type: "AND", children: [leaf("a"), leaf("b")] }, { type: "AND", children: [leaf("c"), leaf("d")] }] };

  // one legacy flat asset and one policy-bound asset under the same policy
  const flat = await createProtectedAssetBundle({ plaintext: "flat", policyId: POLICY, epoch: 1, threshold: 2, trustees });
  const bound = await createProtectedAssetBundle({ plaintext: "bound", policyId: POLICY, epoch: 1, threshold: 2, trustees, policyTree: tree });
  const keyOf = async (bundle: typeof flat, fmt: "flat" | "tree") => {
    const vals = await Promise.all(trustees.slice(0, 2).map((t) => open(t, bundle.shares.find((s) => s.trustee_id === t.id)!.encrypted_share, 1)));
    return fmt === "flat"
      ? reconstructSecretFromShares(vals)
      : reconstructSecretByPolicy(tree, trustees.slice(0, 2).map((t, i) => ({ trusteeId: t.id, value: vals[i] })));
  };
  const flatKey = await keyOf(flat, "flat");
  const boundKey = await keyOf(bound, "tree");

  const rotated = await createPolicyRotationRequest({
    expectedEpoch: 1,
    policyId: POLICY,
    trustees,
    policyTree: tree,
    assets: [
      { assetId: "flat-asset", aesKeyBytes: flatKey, threshold: 2, shareFormat: "flat" },
      { assetId: "bound-asset", aesKeyBytes: boundKey, threshold: 2, shareFormat: "tree" },
    ],
  });
  assert.equal(rotated.expected_epoch, 1);

  const share = async (assetId: string, t: (typeof trustees)[number], epoch: number) =>
    open(t, rotated.assets.find((a) => a.asset_id === assetId)!.shares.find((s) => s.trustee_id === t.id)!.encrypted_share, epoch);

  // formats preserved
  assert.equal(JSON.parse(await share("flat-asset", trustees[0], 2)).scheme, "deaddrop-gf256-v1");
  assert.ok(isTreeShare(await share("bound-asset", trustees[0], 2)));

  // new-epoch shares still recover the SAME key, so the stored ciphertext is untouched
  const newFlat = reconstructSecretFromShares([await share("flat-asset", trustees[1], 2), await share("flat-asset", trustees[2], 2)]);
  assert.equal(new TextDecoder().decode(await decryptProtectedAsset({ ciphertext: flat.ciphertext, nonce: flat.nonce, aad: flat.aad }, newFlat)), "flat");
  const newBound = await reconstructSecretByPolicy(tree, await Promise.all(["c", "d"].map(async (id) => ({
    trusteeId: id, value: await share("bound-asset", trustees.find((t) => t.id === id)!, 2) }))));
  assert.equal(new TextDecoder().decode(await decryptProtectedAsset({ ciphertext: bound.ciphertext, nonce: bound.nonce, aad: bound.aad }, newBound)), "bound");

  // old epoch rejected: new envelopes only open for epoch 2, old ones only for epoch 1 (replay across epochs)
  const newEnvelope = rotated.assets[0].shares[0].encrypted_share;
  await assert.rejects(() => open(trustees[0], newEnvelope, 1), /different recovery epoch/);
  await assert.rejects(() => open(trustees[0], flat.shares[0].encrypted_share, 2), /different recovery epoch/);

  // mixed-epoch flat shares (one old, one new) interpolate to garbage and never open the asset
  const mixed = reconstructSecretFromShares([await open(trustees[0], flat.shares[0].encrypted_share, 1), await share("flat-asset", trustees[1], 2)]);
  await assert.rejects(() => decryptProtectedAsset({ ciphertext: flat.ciphertext, nonce: flat.nonce, aad: flat.aad }, mixed), /Asset decryption failed/);

  // fresh randomness: rotating again gives different shares
  const again = await createPolicyRotationRequest({
    expectedEpoch: 1, policyId: POLICY, trustees, policyTree: tree,
    assets: [{ assetId: "flat-asset", aesKeyBytes: flatKey, threshold: 2, shareFormat: "flat" }],
  });
  assert.notEqual(again.assets[0].shares[0].encrypted_share, rotated.assets[0].shares[0].encrypted_share);
});

test("rotation input validation: unknown trustee keys, duplicate assets, tree format without a tree", async () => {
  const trustees = await Promise.all(["a", "b"].map(makeTrustee));
  const key = crypto.getRandomValues(new Uint8Array(32));
  const base = { expectedEpoch: 1, policyId: POLICY, trustees };
  const one = { assetId: "x", aesKeyBytes: key, threshold: 2, shareFormat: "flat" as const };
  await assert.rejects(() => createPolicyRotationRequest({ ...base, assets: [] }), /At least one/);
  await assert.rejects(() => createPolicyRotationRequest({ ...base, assets: [one, one] }), /Duplicate/);
  await assert.rejects(() => createPolicyRotationRequest({ ...base, expectedEpoch: 0, assets: [one] }), /Invalid current policy epoch/);
  await assert.rejects(() => createPolicyRotationRequest({ ...base, assets: [{ ...one, shareFormat: "tree" }] }), /without its policy tree/);
  await assert.rejects(() => createPolicyRotationRequest({ ...base, trustees: [{ id: "a", public_key: null }, trustees[1]], assets: [one] }));
});
