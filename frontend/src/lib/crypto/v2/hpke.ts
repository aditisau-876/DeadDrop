/**
 * RFC 9180 HPKE base mode, single-shot — REFERENCE implementation over WebCrypto.
 * Suite: DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / AES-256-GCM (AES-128-GCM only
 * for the RFC A.1.1 vector). No custom salt, no key-schedule changes.
 * Production should use hpke-js; vectors in test-vectors/v2 bind both.
 */
import { concat } from "./canonical.js";

export class HpkeError extends Error {}

const KEM_ID = 0x0020;
const KDF_ID = 0x0001;
export const AEAD_AES128 = 0x0001;
export const AEAD_AES256 = 0x0002;
const NK: Record<number, number> = { [AEAD_AES128]: 16, [AEAD_AES256]: 32 };
const NN = 12;
const te = new TextEncoder();
const buf = (b: Uint8Array): BufferSource => b as BufferSource;

const i2osp = (n: number, len: number): Uint8Array => {
  const out = new Uint8Array(len);
  for (let i = len - 1, v = n; i >= 0; i--, v = Math.floor(v / 256)) out[i] = v & 0xff;
  return out;
};

async function hmac(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey("raw", buf(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, buf(data)));
}

async function extract(salt: Uint8Array, ikm: Uint8Array): Promise<Uint8Array> {
  return hmac(salt.length ? salt : new Uint8Array(32), ikm);
}

async function expand(prk: Uint8Array, info: Uint8Array, length: number): Promise<Uint8Array> {
  let out: Uint8Array = new Uint8Array(0);
  let block: Uint8Array = new Uint8Array(0);
  for (let i = 1; out.length < length; i++) {
    block = await hmac(prk, concat(block, info, new Uint8Array([i])));
    out = concat(out, block);
  }
  return out.slice(0, length);
}

const kemSuite = (): Uint8Array => concat(te.encode("KEM"), i2osp(KEM_ID, 2));
const hpkeSuite = (aead: number): Uint8Array =>
  concat(te.encode("HPKE"), i2osp(KEM_ID, 2), i2osp(KDF_ID, 2), i2osp(aead, 2));

const labeledExtract = (suite: Uint8Array, salt: Uint8Array, label: string, ikm: Uint8Array) =>
  extract(salt, concat(te.encode("HPKE-v1"), suite, te.encode(label), ikm));

const labeledExpand = (suite: Uint8Array, prk: Uint8Array, label: string, info: Uint8Array, len: number) =>
  expand(prk, concat(i2osp(len, 2), te.encode("HPKE-v1"), suite, te.encode(label), info), len);

const PKCS8_PREFIX = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20]);

async function importPrivate(sk: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey("pkcs8", buf(concat(PKCS8_PREFIX, sk)), { name: "X25519" }, true, ["deriveBits"]);
}

export async function publicKey(sk: Uint8Array): Promise<Uint8Array> {
  const jwk = await crypto.subtle.exportKey("jwk", await importPrivate(sk));
  const b64 = (jwk.x as string).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

async function dh(sk: Uint8Array, pk: Uint8Array): Promise<Uint8Array> {
  const pub = await crypto.subtle.importKey("raw", buf(pk), { name: "X25519" }, false, []);
  const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: "X25519", public: pub }, await importPrivate(sk), 256));
  if (bits.every((b) => b === 0)) throw new HpkeError("Low-order X25519 public key.");
  return bits;
}

async function extractAndExpand(dhValue: Uint8Array, kemContext: Uint8Array): Promise<Uint8Array> {
  const suite = kemSuite();
  const prk = await labeledExtract(suite, new Uint8Array(0), "eae_prk", dhValue);
  return labeledExpand(suite, prk, "shared_secret", kemContext, 32);
}

async function keySchedule(aead: number, sharedSecret: Uint8Array, info: Uint8Array) {
  const suite = hpkeSuite(aead);
  const pskIdHash = await labeledExtract(suite, new Uint8Array(0), "psk_id_hash", new Uint8Array(0));
  const infoHash = await labeledExtract(suite, new Uint8Array(0), "info_hash", info);
  const context = concat(new Uint8Array([0]), pskIdHash, infoHash);
  const secret = await labeledExtract(suite, sharedSecret, "secret", new Uint8Array(0));
  return {
    key: await labeledExpand(suite, secret, "key", context, NK[aead]),
    nonce: await labeledExpand(suite, secret, "base_nonce", context, NN),
  };
}

async function aesKey(key: Uint8Array, usage: "encrypt" | "decrypt"): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", buf(key), "AES-GCM", false, [usage]);
}

export async function seal(
  recipientPk: Uint8Array,
  info: Uint8Array,
  aad: Uint8Array,
  plaintext: Uint8Array,
  ephemeralSk?: Uint8Array,
  aead: number = AEAD_AES256,
): Promise<{ enc: Uint8Array; ciphertext: Uint8Array }> {
  const skE = ephemeralSk ?? crypto.getRandomValues(new Uint8Array(32));
  const enc = await publicKey(skE);
  const shared = await extractAndExpand(await dh(skE, recipientPk), concat(enc, recipientPk));
  const { key, nonce } = await keySchedule(aead, shared, info);
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: buf(nonce), additionalData: buf(aad) },
    await aesKey(key, "encrypt"),
    buf(plaintext),
  );
  return { enc, ciphertext: new Uint8Array(ct) };
}

export async function open(
  recipientSk: Uint8Array,
  enc: Uint8Array,
  info: Uint8Array,
  aad: Uint8Array,
  ciphertext: Uint8Array,
  aead: number = AEAD_AES256,
): Promise<Uint8Array> {
  const pkR = await publicKey(recipientSk);
  const shared = await extractAndExpand(await dh(recipientSk, enc), concat(enc, pkR));
  const { key, nonce } = await keySchedule(aead, shared, info);
  try {
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: buf(nonce), additionalData: buf(aad) },
      await aesKey(key, "decrypt"),
      buf(ciphertext),
    );
    return new Uint8Array(pt);
  } catch {
    throw new HpkeError("HPKE decryption failed.");
  }
}
