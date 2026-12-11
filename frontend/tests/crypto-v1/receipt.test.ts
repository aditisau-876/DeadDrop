import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { computeRecoveryReceipt, type ReceiptContext } from "../../src/lib/crypto/recoveryReceipt.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const vectors: any = JSON.parse(readFileSync(resolve(process.cwd(), "../test-vectors/v1/recovery_receipt.json"), "utf8"));
const key = Uint8Array.from(vectors.key_hex.match(/../g).map((h: string) => parseInt(h, 16)));
const CONTRACT = "0x5FbDB2315678afecb367f032d93F642f64180aa3";
const ctx: ReceiptContext = { recoveryId: "r", assetId: "a", policyId: "p", epoch: 1, chainId: 31337, contractAddress: CONTRACT };

test("recovery receipt matches the shared Python vectors", async () => {
  for (const c of vectors.cases) {
    const got = await computeRecoveryReceipt(key, {
      recoveryId: c.recovery_id, assetId: c.asset_id, policyId: c.policy_id, epoch: c.epoch,
      chainId: c.chain_id, contractAddress: c.contract_address,
    });
    assert.equal(got, c.receipt);
  }
});

test("receipt is bound to every context field", async () => {
  const base = await computeRecoveryReceipt(key, ctx);
  const variants: ReceiptContext[] = [
    { ...ctx, recoveryId: "r2" }, { ...ctx, assetId: "a2" }, { ...ctx, policyId: "p2" }, { ...ctx, epoch: 2 },
    { ...ctx, chainId: 1 }, { ...ctx, contractAddress: "0x0000000000000000000000000000000000000001" },
  ];
  for (const v of variants) assert.notEqual(await computeRecoveryReceipt(key, v), base);
  assert.equal(await computeRecoveryReceipt(key, { ...ctx, contractAddress: CONTRACT.toLowerCase() }), base);
});

test("receipt depends on the key only and is opaque", async () => {
  const base = await computeRecoveryReceipt(key, ctx);
  assert.notEqual(await computeRecoveryReceipt(new Uint8Array(32), ctx), base);
  const named = await computeRecoveryReceipt(key, { ...ctx, recoveryId: "secret-recovery-name" });
  assert.equal(named.length, 66);
  assert.ok(!named.includes("secret"));
});

test("invalid inputs are rejected", async () => {
  await assert.rejects(() => computeRecoveryReceipt(new Uint8Array(31), ctx));
  await assert.rejects(() => computeRecoveryReceipt(key, { ...ctx, epoch: -1 }));
  await assert.rejects(() => computeRecoveryReceipt(key, { ...ctx, chainId: -1 }));
});
