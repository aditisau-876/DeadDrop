/**
 * Compatibility fixtures for the two ACTIVE V1 share formats.
 *
 *  - legacy_flat_asset.json  : a flat (deaddrop-gf256-v1) asset frozen at creation; it must stay
 *                              recoverable by every future version of the code.
 *  - tree_asset.json         : a policy-bound (deaddrop-tree-v1) asset, also frozen; its decrypted
 *                              shares are exported so the Python implementation can reconstruct them.
 *  - py_tree_shares.json     : tree shares created by the Python implementation; TypeScript must
 *                              reconstruct the same secret.
 *
 * Regenerate the two frozen assets deliberately with:  WRITE_FIXTURES=1 npm run test:v1
 * (contains throw-away test keys only, never real secrets).
 */
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

import {
  createProtectedAssetBundle,
  decryptProtectedAsset,
  decryptTrusteeShare,
  reconstructSecretFromShares,
} from "../../src/lib/crypto/recovery.js";
import { reconstructSecretByPolicy, type PolicyNode } from "../../src/lib/crypto/policySharing.js";

const dir = resolve(process.cwd(), "../test-vectors/v1");
const b64 = (bytes: Uint8Array): string => btoa(String.fromCharCode(...bytes));
const hex = (bytes: Uint8Array): string => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const fromHex = (h: string): Uint8Array => Uint8Array.from(h.match(/../g)!.map((x) => parseInt(x, 16)));
const leaf = (id: string): PolicyNode => ({ type: "LEAF", trustee_id: id });
const POLICY = "fixture-policy";
const EPOCH = 3;
const PLAINTEXT = "legacy asset: must remain recoverable";

async function makeTrustee(id: string) {
  const pair = (await crypto.subtle.generateKey({ name: "X25519" } as AlgorithmIdentifier, true, ["deriveBits"])) as CryptoKeyPair;
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  return { id, name: id, public_key: b64(pub), private_key: b64(pkcs8.slice(pkcs8.length - 32)) };
}

async function decryptAll(fx: any) {
  const out: Record<string, string> = {};
  for (const t of fx.trustees) {
    const pkg = fx.bundle.shares.find((s: any) => s.trustee_id === t.id);
    out[t.id] = (await decryptTrusteeShare(pkg.encrypted_share, t.private_key, { policyId: fx.policy_id, trusteeId: t.id, epoch: fx.epoch })).value;
  }
  return out;
}

if (process.env.WRITE_FIXTURES) {
  test("WRITE fixtures", async () => {
    const flatT = await Promise.all(["a", "b", "c"].map(makeTrustee));
    const flat = await createProtectedAssetBundle({ plaintext: PLAINTEXT, policyId: POLICY, epoch: EPOCH, threshold: 2, trustees: flatT });
    writeFileSync(resolve(dir, "legacy_flat_asset.json"), JSON.stringify({ format: "flat", plaintext: PLAINTEXT, policy_id: POLICY, epoch: EPOCH, trustees: flatT, bundle: flat }, null, 1) + "\n");

    const tree: PolicyNode = { type: "OR", children: [{ type: "AND", children: [leaf("a"), leaf("b")] }, { type: "AND", children: [leaf("c"), leaf("d")] }] };
    const treeT = await Promise.all(["a", "b", "c", "d"].map(makeTrustee));
    const bundle = await createProtectedAssetBundle({ plaintext: PLAINTEXT, policyId: POLICY, epoch: EPOCH, threshold: 2, trustees: treeT, policyTree: tree });
    const fx: any = { format: "tree", plaintext: PLAINTEXT, policy_id: POLICY, epoch: EPOCH, tree, trustees: treeT, bundle };
    const shares = await decryptAll(fx);
    const key = await reconstructSecretByPolicy(tree, ["a", "b"].map((id) => ({ trusteeId: id, value: shares[id] })));
    fx.decrypted_shares = shares;          // test-only export so Python can reconstruct
    fx.aes_key_hex = hex(key);
    writeFileSync(resolve(dir, "tree_asset.json"), JSON.stringify(fx, null, 1) + "\n");
  });
} else {
  test("frozen legacy FLAT asset is still recoverable", async () => {
    const fx = JSON.parse(readFileSync(resolve(dir, "legacy_flat_asset.json"), "utf8"));
    const shares = await decryptAll(fx);
    assert.ok(Object.values(shares).every((v) => JSON.parse(v).scheme === "deaddrop-gf256-v1"));
    const key = reconstructSecretFromShares([shares.a, shares.c]);
    const p = fx.bundle;
    assert.equal(new TextDecoder().decode(await decryptProtectedAsset({ ciphertext: p.ciphertext, nonce: p.nonce, aad: p.aad }, key)), fx.plaintext);
  });

  test("asset created by the ORIGINAL release code is recoverable by the current code", async () => {
    // Produced by the unmodified recovery.ts from the first upload (see "provenance" in the file),
    // i.e. by OLDER code, not by the code under test.
    const fx = JSON.parse(readFileSync(resolve(dir, "original_release_flat_asset.json"), "utf8"));
    assert.match(fx.provenance, /first uploaded/);
    const shares = await decryptAll(fx);
    assert.ok(Object.values(shares).every((v) => JSON.parse(v).scheme === "deaddrop-gf256-v1"));
    for (const pair of [["a", "b"], ["a", "c"], ["b", "c"]]) {
      const key = reconstructSecretFromShares(pair.map((id) => shares[id]));
      const p = fx.bundle;
      assert.equal(new TextDecoder().decode(await decryptProtectedAsset({ ciphertext: p.ciphertext, nonce: p.nonce, aad: p.aad }, key)), fx.plaintext);
    }
  });

  test("frozen policy-bound TREE asset is still recoverable, and cross-branch sets are not", async () => {
    const fx = JSON.parse(readFileSync(resolve(dir, "tree_asset.json"), "utf8"));
    const shares = await decryptAll(fx);
    assert.ok(Object.values(shares).every((v) => JSON.parse(v).scheme === "deaddrop-tree-v1"));
    const key = await reconstructSecretByPolicy(fx.tree, ["c", "d"].map((id) => ({ trusteeId: id, value: shares[id] })));
    assert.equal(hex(key), fx.aes_key_hex);
    const p = fx.bundle;
    assert.equal(new TextDecoder().decode(await decryptProtectedAsset({ ciphertext: p.ciphertext, nonce: p.nonce, aad: p.aad }, key)), fx.plaintext);
    await assert.rejects(() => reconstructSecretByPolicy(fx.tree, ["a", "c"].map((id) => ({ trusteeId: id, value: shares[id] }))));
  });

  test("tree shares created by the PYTHON implementation reconstruct in TypeScript", async () => {
    const fx = JSON.parse(readFileSync(resolve(dir, "py_tree_shares.json"), "utf8"));
    for (const ids of [["a", "b"], ["c", "d"]]) {
      const key = await reconstructSecretByPolicy(fx.tree, ids.map((id) => ({ trusteeId: id, value: fx.shares[id] })));
      assert.equal(hex(key), fx.secret_hex);
    }
    assert.equal(existsSync(resolve(dir, "py_tree_shares.json")), true);
    void fromHex;
  });
}
