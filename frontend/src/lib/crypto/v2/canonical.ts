/** Canonical length-prefixed encoding shared with backend/app/crypto/v2/canonical.py. */

const MAX_ITEM = 1 << 20;
const enc = new TextEncoder();

export type Part = Uint8Array | string | number | bigint;

export function u32(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0 || n >= 2 ** 32) throw new Error("u32 out of range");
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n, false);
  return out;
}

export function u64(n: number | bigint): Uint8Array {
  const v = BigInt(n);
  if (v < 0n || v >= 1n << 64n) throw new Error("u64 out of range");
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, v, false);
  return out;
}

export function concat(...arrays: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(arrays.reduce((n, a) => n + a.length, 0));
  let pos = 0;
  for (const a of arrays) {
    out.set(a, pos);
    pos += a.length;
  }
  return out;
}

export function item(data: Uint8Array): Uint8Array {
  if (data.length > MAX_ITEM) throw new Error("item too large");
  return concat(u32(data.length), data);
}

export function encode(...parts: Part[]): Uint8Array {
  return concat(
    ...parts.map((part) => {
      let bytes: Uint8Array;
      if (typeof part === "number" || typeof part === "bigint") bytes = u64(part);
      else if (typeof part === "string") bytes = enc.encode(part);
      else bytes = part;
      return item(bytes);
    }),
  );
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data as BufferSource));
}

export async function sha512(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-512", data as BufferSource));
}
