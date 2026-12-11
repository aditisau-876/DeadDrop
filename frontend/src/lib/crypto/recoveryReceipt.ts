/**
 * Opaque recovery receipt (V1 suite). Mirror of backend/app/crypto/recovery_receipt.py.
 *
 * receipt = HMAC-SHA256(HKDF-SHA256(recovered AES key, "DeadDrop/v1/recovery-receipt/key"),
 *                       canonical(recoveryId, assetId, policyId, epoch))
 *
 * It replaces keccak256(plaintext), which let anyone test guesses against a low-entropy secret.
 * It is client-reported key-confirmation evidence: it is NOT proof of decryption to anyone who
 * does not hold the key, and the contract cannot verify it.
 */
const te = new TextEncoder();
const buf = (b: Uint8Array): BufferSource => b as BufferSource;
const KEY_INFO = te.encode("DeadDrop/v1/recovery-receipt/key");

function lp(data: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + data.length);
  new DataView(out.buffer).setUint32(0, data.length, false);
  out.set(data, 4);
  return out;
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let pos = 0;
  for (const p of parts) {
    out.set(p, pos);
    pos += p.length;
  }
  return out;
}

export interface ReceiptContext {
  recoveryId: string;
  assetId: string;
  policyId: string;
  epoch: number;
  chainId: number;
  contractAddress: string;
}

export function canonicalReceiptInput(c: ReceiptContext): Uint8Array {
  if (!Number.isSafeInteger(c.epoch) || c.epoch < 0) throw new Error("Invalid epoch.");
  if (!Number.isSafeInteger(c.chainId) || c.chainId < 0) throw new Error("Invalid chain id.");
  const epoch = new Uint8Array(8);
  new DataView(epoch.buffer).setBigUint64(0, BigInt(c.epoch), false);
  const chain = new Uint8Array(8);
  new DataView(chain.buffer).setBigUint64(0, BigInt(c.chainId), false);
  return concat(
    lp(te.encode("DeadDrop/v1/recovery-receipt")),
    lp(te.encode(c.recoveryId)),
    lp(te.encode(c.assetId)),
    lp(te.encode(c.policyId)),
    lp(epoch),
    lp(chain),
    lp(te.encode(c.contractAddress.toLowerCase())),
  );
}

async function hmac(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey("raw", buf(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, buf(data)));
}

export async function computeRecoveryReceipt(aesKey: Uint8Array, context: ReceiptContext): Promise<string> {
  if (aesKey.length !== 32) throw new Error("The recovered AES-256 key must be 32 bytes.");
  const prk = await hmac(new Uint8Array(32), aesKey);
  const receiptKey = await hmac(prk, concat(KEY_INFO, new Uint8Array([1])));
  const mac = await hmac(receiptKey, canonicalReceiptInput(context));
  return "0x" + Array.from(mac, (b) => b.toString(16).padStart(2, "0")).join("");
}
