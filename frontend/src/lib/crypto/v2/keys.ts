/** DEK / KCV derivation and context-bound HPKE envelopes (mirror of keys.py). */
import { concat, encode, sha256 } from "./canonical.js";
import * as hpke from "./hpke.js";
import { RistrettoError, scalarFromBytes, scalarToBytes } from "./ristretto255.js";
import type { Share } from "./pedersen.js";

export const PROTOCOL = "DeadDrop/v2";
const buf = (b: Uint8Array): BufferSource => b as BufferSource;

async function hmac(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey("raw", buf(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, buf(data)));
}

/** RFC 5869 HKDF-SHA256 (single 32-byte block is all this protocol needs). */
export async function hkdf(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array): Promise<Uint8Array> {
  const prk = await hmac(salt, ikm);
  return hmac(prk, concat(info, new Uint8Array([1])));
}

export async function deriveDek(
  s: bigint, kdfSalt: Uint8Array, assetId: string, policyId: string, keyGeneration: number,
): Promise<Uint8Array> {
  if (kdfSalt.length !== 32) throw new Error("kdfSalt must be 32 bytes");
  return hkdf(scalarToBytes(s), kdfSalt, encode(PROTOCOL, "dek", assetId, policyId, keyGeneration));
}

export async function deriveKcv(
  s: bigint, assetId: string, policyId: string, keyGeneration: number,
): Promise<Uint8Array> {
  return hkdf(
    scalarToBytes(s),
    encode(PROTOCOL, "kcv-salt"),
    encode(PROTOCOL, "kcv", assetId, policyId, keyGeneration),
  );
}

export interface EnvelopeContext {
  chainId: number;
  contractAddress: string;
  assetId: string;
  policyId: string;
  governanceVersion: number;
  membershipHash: Uint8Array;
  keyGeneration: number;
  epoch: number;
  trusteeId: string;
  recipientPublicKey: Uint8Array;
  envelopeType?: string;
}

export function buildInfo(c: EnvelopeContext): Uint8Array {
  return encode(
    PROTOCOL, "envelope", c.chainId, c.contractAddress.toLowerCase(), c.assetId, c.policyId,
    c.governanceVersion, c.membershipHash, c.keyGeneration, c.epoch, c.trusteeId, c.recipientPublicKey,
  );
}

export async function buildAad(c: EnvelopeContext): Promise<Uint8Array> {
  return encode(PROTOCOL, "aad", await sha256(buildInfo(c)), c.envelopeType ?? "share-bundle");
}

export function encodeShareBundle(shares: ReadonlyMap<number, Share>): Uint8Array {
  const parts = [...shares.keys()].sort((a, b) => a - b).map((leaf) => {
    const [y, yb] = shares.get(leaf)!;
    return encode(leaf, scalarToBytes(y), scalarToBytes(yb));
  });
  return encode(parts.length, ...parts);
}

export function decodeShareBundle(data: Uint8Array): Map<number, Share> {
  const read = (b: Uint8Array, pos: number): [Uint8Array, number] => {
    if (pos + 4 > b.length) throw new Error("malformed share bundle");
    const n = new DataView(b.buffer, b.byteOffset + pos, 4).getUint32(0, false);
    if (pos + 4 + n > b.length) throw new Error("malformed share bundle");
    return [b.slice(pos + 4, pos + 4 + n), pos + 4 + n];
  };
  const u64 = (b: Uint8Array): number => {
    if (b.length !== 8) throw new Error("malformed share bundle");
    return Number(new DataView(b.buffer, b.byteOffset, 8).getBigUint64(0, false));
  };
  let [countRaw, pos] = read(data, 0);
  const count = u64(countRaw);
  if (count > 64) throw new Error("too many shares in bundle");
  const out = new Map<number, Share>();
  for (let k = 0; k < count; k++) {
    let blob: Uint8Array;
    [blob, pos] = read(data, pos);
    let p: number;
    let idxRaw: Uint8Array, yRaw: Uint8Array, ybRaw: Uint8Array;
    [idxRaw, p] = read(blob, 0);
    [yRaw, p] = read(blob, p);
    [ybRaw, p] = read(blob, p);
    const idx = u64(idxRaw);
    if (yRaw.length !== 32 || ybRaw.length !== 32 || out.has(idx) || p !== blob.length) {
      throw new Error("malformed share bundle");
    }
    out.set(idx, [scalarFromBytes(yRaw), scalarFromBytes(ybRaw)]);
  }
  if (pos !== data.length) throw new Error("malformed share bundle");
  return out;
}

export async function sealEnvelope(c: EnvelopeContext, shares: ReadonlyMap<number, Share>, ephemeralSk?: Uint8Array) {
  return hpke.seal(c.recipientPublicKey, buildInfo(c), await buildAad(c), encodeShareBundle(shares), ephemeralSk);
}

export async function openEnvelope(
  c: EnvelopeContext, recipientSk: Uint8Array, enc: Uint8Array, ciphertext: Uint8Array,
): Promise<Map<number, Share>> {
  const pt = await hpke.open(recipientSk, enc, buildInfo(c), await buildAad(c), ciphertext);
  return decodeShareBundle(pt);
}

export { RistrettoError };
