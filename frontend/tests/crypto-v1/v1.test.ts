/**
 * V1 suite tests: the ACTIVE modules (recovery.ts, policySharing.ts), not the experimental V2 code.
 * Covers both V1 share formats (flat GF(256) and policy-bound deaddrop-tree-v1).
 */
import test from "node:test";
import assert from "node:assert/strict";

import {
  createProtectedAssetBundle,
  decryptProtectedAsset,
  decryptTrusteeShare,
  reconstructSecretFromShares,
  verifyShareCommitment,
  type AssetTrusteeInput,
} from "../../src/lib/crypto/recovery.js";
import {
  canReconstruct,
  isTreeShare,
  reconstructSecretByPolicy,
  type PolicyNode,
} from "../../src/lib/crypto/policySharing.js";

const b64 = (bytes: Uint8Array): string => btoa(String.fromCharCode(...bytes));
const unb64 = (s: string): Uint8Array => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const leaf = (id: string): PolicyNode => ({ type: "LEAF", trustee_id: id });
const AND = (...c: PolicyNode[]): PolicyNode => ({ type: "AND", children: c });
const OR = (...c: PolicyNode[]): PolicyNode => ({ type: "OR", children: c });
const POLICY = "policy-1";
const EPOCH = 1;
const PLAINTEXT = "correct horse battery staple — seed phrase";

interface Trustee extends AssetTrusteeInput {
  privateKey: string; // base64 raw 32 bytes, the format decryptTrusteeShare expects
}

async function makeTrustee(id: string): Promise<Trustee> {
  const pair = (await crypto.subtle.generateKey({ name: "X25519" } as AlgorithmIdentifier, true, ["deriveBits"])) as CryptoKeyPair;
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  return { id, name: id, public_key: b64(pub), privateKey: b64(pkcs8.slice(pkcs8.length - 32)) };
}

async function setup(ids: string[], opts: { threshold?: number; policyTree?: PolicyNode } = {}) {
  const trustees = await Promise.all(ids.map(makeTrustee));
  const bundle = await createProtectedAssetBundle({
    plaintext: PLAINTEXT,
    policyId: POLICY,
    epoch: EPOCH,
    threshold: opts.threshold ?? 2,
    trustees,
    policyTree: opts.policyTree ?? null,
  });
  const shares = new Map<string, { value: string; packageIndex: number }>();
  for (const trustee of trustees) {
    const pkg = bundle.shares.find((s) => s.trustee_id === trustee.id)!;
    const dec = await decryptTrusteeShare(pkg.encrypted_share, trustee.privateKey, {
      policyId: POLICY, trusteeId: trustee.id, epoch: EPOCH,
    });
    assert.ok(await verifyShareCommitment(dec, pkg.commitment));
    shares.set(trustee.id, { value: dec.value, packageIndex: 0 });
  }
  return { trustees, bundle, shares };
}

const payloadOf = (b: { ciphertext: string; nonce: string; aad: string }) => ({ ciphertext: b.ciphertext, nonce: b.nonce, aad: b.aad });

// =========================================================== flat Shamir (legacy V1 format)
test("flat format: every threshold subset recovers the asset; scheme is deaddrop-gf256-v1", async () => {
  const { bundle, shares } = await setup(["a", "b", "c"], { threshold: 2 });
  const values = ["a", "b", "c"].map((id) => shares.get(id)!.value);
  assert.ok(values.every((v) => JSON.parse(v).scheme === "deaddrop-gf256-v1" && !isTreeShare(v)));
  for (const pair of [[0, 1], [0, 2], [1, 2], [0, 1, 2]]) {
    const key = reconstructSecretFromShares(pair.map((i) => values[i]));
    assert.equal(new TextDecoder().decode(await decryptProtectedAsset(payloadOf(bundle), key)), PLAINTEXT);
  }
});

test("flat format: below-threshold, duplicate, tampered and malformed shares never recover", async () => {
  const { bundle, shares } = await setup(["a", "b", "c"], { threshold: 3 });
  const [a, b, c] = ["a", "b", "c"].map((id) => shares.get(id)!.value);
  assert.throws(() => reconstructSecretFromShares([a]), /At least two/);
  // two of three-needed: interpolation succeeds mathematically but yields the wrong key
  await assert.rejects(() => decryptProtectedAsset(payloadOf(bundle), reconstructSecretFromShares([a, b])), /Asset decryption failed/);
  assert.throws(() => reconstructSecretFromShares([a, a, b]), /Duplicate/);
  const tampered = JSON.stringify({ ...JSON.parse(c), y: b64(new Uint8Array(32).fill(7)) });
  await assert.rejects(() => decryptProtectedAsset(payloadOf(bundle), reconstructSecretFromShares([a, b, tampered])), /Asset decryption failed/);
  assert.throws(() => reconstructSecretFromShares([a, "not json"]), /GF\(256\)/);
  assert.throws(() => reconstructSecretFromShares([a, JSON.stringify({ scheme: "other", x: 1, y: "AA==" })]), /Invalid Shamir share format/);
  assert.throws(() => reconstructSecretFromShares([a, JSON.stringify({ ...JSON.parse(b), y: b64(new Uint8Array(5)) })]), /lengths/);
  assert.equal(new TextDecoder().decode(await decryptProtectedAsset(payloadOf(bundle), reconstructSecretFromShares([a, b, c]))), PLAINTEXT);
});

// =========================================================== policy-bound tree format (deaddrop-tree-v1)
test("tree format: nested policy, authorised sets recover, cross-branch set does not", async () => {
  const tree = OR(AND(leaf("a"), leaf("b")), AND(leaf("c"), leaf("d")));
  const { bundle, shares } = await setup(["a", "b", "c", "d"], { policyTree: tree });
  const get = (ids: string[]) => ids.map((id) => ({ trusteeId: id, value: shares.get(id)!.value }));
  assert.ok(get(["a"]).every((s) => JSON.parse(s.value).scheme === "deaddrop-tree-v1" && isTreeShare(s.value)));
  for (const ids of [["a", "b"], ["c", "d"], ["a", "b", "c"]]) {
    assert.ok(canReconstruct(tree, new Set(ids)));
    const key = await reconstructSecretByPolicy(tree, get(ids));
    assert.equal(new TextDecoder().decode(await decryptProtectedAsset(payloadOf(bundle), key)), PLAINTEXT);
  }
  for (const ids of [["a"], ["a", "c"], ["b", "d"], []]) {
    assert.ok(!canReconstruct(tree, new Set(ids)));
    await assert.rejects(() => reconstructSecretByPolicy(tree, get(ids)), /do not satisfy/);
  }
  assert.equal(bundle.threshold, 2); // display value = smallest authorised set
});

test("tree format: duplicate, foreign-tree and mismatched-trustee shares are rejected", async () => {
  const tree = OR(AND(leaf("a"), leaf("b")), AND(leaf("c"), leaf("d")));
  const { shares } = await setup(["a", "b", "c", "d"], { policyTree: tree });
  const mk = (id: string, as = id) => ({ trusteeId: as, value: shares.get(id)!.value });
  await assert.rejects(() => reconstructSecretByPolicy(tree, [mk("a"), mk("a")]), /Duplicate/);
  await assert.rejects(() => reconstructSecretByPolicy(tree, [mk("a", "b"), mk("b")]), /different trustee/);
  const other = OR(leaf("a"), AND(leaf("b"), leaf("c"), leaf("d")));
  await assert.rejects(() => reconstructSecretByPolicy(other, [mk("a")]), /different policy tree/);
});

test("tree format: invalid policy structures are refused at creation", async () => {
  const trustees = await Promise.all(["a", "b", "c"].map(makeTrustee));
  const base = { plaintext: "x", policyId: POLICY, epoch: 1, threshold: 2, trustees };
  const bad: Array<[PolicyNode, RegExp]> = [
    [AND(leaf("a"), leaf("a"), leaf("b"), leaf("c")), /appears more than once/],          // V1 trees use each trustee once
    [AND(leaf("a"), leaf("b")), /exactly once/],                                           // trustee c unreferenced
    [AND(leaf("a"), leaf("b"), leaf("c"), leaf("zzz")), /not assigned/],                   // unknown trustee
    [{ type: "THRESHOLD", threshold: 5, children: [leaf("a"), leaf("b"), leaf("c")] }, /THRESHOLD must be between/],
  ];
  for (const [policyTree, message] of bad) await assert.rejects(() => createProtectedAssetBundle({ ...base, policyTree }), message);
  await assert.rejects(() => createProtectedAssetBundle({ ...base, trustees: [trustees[0]] }), /At least two/);
  await assert.rejects(() => createProtectedAssetBundle({ ...base, threshold: 9 }), /threshold/);
  await assert.rejects(() => createProtectedAssetBundle({ ...base, plaintext: "" }), /asset content/);
  await assert.rejects(() => createProtectedAssetBundle({ ...base, trustees: [...trustees.slice(0, 2), { ...trustees[2], public_key: null }] }), /public key/);
});

// =========================================================== the two formats must never be mixed
test("flat and tree shares are never combined across formats", async () => {
  const flat = await setup(["a", "b", "c"], { threshold: 2 });
  const tree = AND(leaf("a"), leaf("b"), leaf("c"));
  const treeSetup = await setup(["a", "b", "c"], { policyTree: tree });
  const flatValues = ["a", "b"].map((id) => flat.shares.get(id)!.value);
  const treeValues = ["a", "b"].map((id) => treeSetup.shares.get(id)!.value);
  assert.throws(() => reconstructSecretFromShares([flatValues[0], treeValues[1]]), /Invalid Shamir share format/);
  assert.throws(() => reconstructSecretFromShares(treeValues), /Invalid Shamir share format/);
  await assert.rejects(() => reconstructSecretByPolicy(tree, [{ trusteeId: "a", value: flatValues[0] }, { trusteeId: "b", value: flatValues[1] }]), /Invalid DeadDrop policy share/);
  // and a key reconstructed from the other asset's shares cannot open this asset
  const wrongKey = reconstructSecretFromShares(flatValues);
  await assert.rejects(() => decryptProtectedAsset(payloadOf(treeSetup.bundle), wrongKey), /Asset decryption failed/);
});

// =========================================================== envelopes and asset ciphertext
test("share envelopes: wrong key, wrong context, replay and tampering are rejected", async () => {
  const { trustees, bundle } = await setup(["a", "b"], { threshold: 2 });
  const pkg = bundle.shares.find((s) => s.trustee_id === "a")!;
  const ctx = { policyId: POLICY, trusteeId: "a", epoch: EPOCH };
  await assert.rejects(() => decryptTrusteeShare(pkg.encrypted_share, trustees[1].privateKey, ctx), /Share decryption failed/);          // another trustee's key
  await assert.rejects(() => decryptTrusteeShare(pkg.encrypted_share, trustees[0].privateKey, { ...ctx, epoch: 2 }), /different recovery epoch/); // replay in another epoch
  await assert.rejects(() => decryptTrusteeShare(pkg.encrypted_share, trustees[0].privateKey, { ...ctx, trusteeId: "b" }), /different trustee/);
  await assert.rejects(() => decryptTrusteeShare(pkg.encrypted_share, trustees[0].privateKey, { ...ctx, policyId: "policy-2" }), /different policy/);
  const env = JSON.parse(new TextDecoder().decode(unb64(pkg.encrypted_share)));
  const reseal = (patch: object) => b64(new TextEncoder().encode(JSON.stringify({ ...env, ...patch })));
  const ct = unb64(env.ciphertext);
  const flippedBody = ct.slice(); flippedBody[0] ^= 1;
  const flippedTag = ct.slice(); flippedTag[ct.length - 1] ^= 1;
  await assert.rejects(() => decryptTrusteeShare(reseal({ ciphertext: b64(flippedBody) }), trustees[0].privateKey, ctx), /Share decryption failed/);
  await assert.rejects(() => decryptTrusteeShare(reseal({ ciphertext: b64(flippedTag) }), trustees[0].privateKey, ctx), /Share decryption failed/);   // authentication tag
  await assert.rejects(() => decryptTrusteeShare(reseal({ nonce: b64(new Uint8Array(8)) }), trustees[0].privateKey, ctx), /Invalid AES-GCM nonce/);
  const flippedNonce = unb64(env.nonce); flippedNonce[0] ^= 1;
  await assert.rejects(() => decryptTrusteeShare(reseal({ nonce: b64(flippedNonce) }), trustees[0].privateKey, ctx), /Share decryption failed/);
  await assert.rejects(() => decryptTrusteeShare(b64(new TextEncoder().encode("{}")), trustees[0].privateKey, ctx));
  await assert.rejects(() => decryptTrusteeShare("%%%not-base64%%%", trustees[0].privateKey, ctx));
  await assert.rejects(() => decryptTrusteeShare(pkg.encrypted_share, b64(new Uint8Array(5)), ctx), /32 bytes/);
});

test("commitments detect modified shares and reject malformed commitments", async () => {
  const { bundle, shares, trustees } = await setup(["a", "b"], { threshold: 2 });
  const pkg = bundle.shares[0];
  const real = { value: shares.get(pkg.trustee_id)!.value, policyId: POLICY, trusteeId: pkg.trustee_id, epoch: EPOCH };
  assert.ok(await verifyShareCommitment(real, pkg.commitment));
  assert.ok(!(await verifyShareCommitment({ ...real, value: real.value + " " }, pkg.commitment)));
  assert.ok(!(await verifyShareCommitment({ ...real, epoch: 2 }, pkg.commitment)));
  assert.ok(!(await verifyShareCommitment({ ...real, trusteeId: trustees[1].id }, pkg.commitment)));
  await assert.rejects(() => verifyShareCommitment(real, "abc"), /Invalid SHA-256 commitment/);
});

test("asset ciphertext: modified body, tag, nonce, aad or key never decrypt", async () => {
  const { bundle, shares } = await setup(["a", "b"], { threshold: 2 });
  const key = reconstructSecretFromShares(["a", "b"].map((id) => shares.get(id)!.value));
  const p = payloadOf(bundle);
  assert.equal(new TextDecoder().decode(await decryptProtectedAsset(p, key)), PLAINTEXT);
  const flip = (s: string, i: number) => { const x = unb64(s); x[i < 0 ? x.length + i : i] ^= 1; return b64(x); };
  await assert.rejects(() => decryptProtectedAsset({ ...p, ciphertext: flip(p.ciphertext, 0) }, key), /Asset decryption failed/);
  await assert.rejects(() => decryptProtectedAsset({ ...p, ciphertext: flip(p.ciphertext, -1) }, key), /Asset decryption failed/); // tag
  await assert.rejects(() => decryptProtectedAsset({ ...p, nonce: flip(p.nonce, 0) }, key), /Asset decryption failed/);
  await assert.rejects(() => decryptProtectedAsset({ ...p, aad: b64(new TextEncoder().encode("deaddrop:asset:policy-2:1")) }, key), /Asset decryption failed/);
  const wrong = key.slice(); wrong[0] ^= 1;
  await assert.rejects(() => decryptProtectedAsset(p, wrong), /Asset decryption failed/);
  await assert.rejects(() => decryptProtectedAsset({ ...p, nonce: b64(new Uint8Array(5)) }, key));
});

test("each protection uses fresh randomness (nonce, key, shares)", async () => {
  const one = await setup(["a", "b"], { threshold: 2 });
  const two = await setup(["a", "b"], { threshold: 2 });
  assert.notEqual(one.bundle.nonce, two.bundle.nonce);
  assert.notEqual(one.bundle.ciphertext, two.bundle.ciphertext);
  assert.notEqual(one.shares.get("a")!.value, two.shares.get("a")!.value);
});
