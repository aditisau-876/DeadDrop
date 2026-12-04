/**
 * ristretto255 (RFC 9496) — REFERENCE implementation for tests and vectors.
 *
 * BigInt, non-constant-time. Production builds should route the `Group`
 * operations through @noble/curves (audited); the shared vectors in
 * test-vectors/v2 are the contract both implementations must satisfy.
 */

export const P = (1n << 255n) - 19n;
export const L = (1n << 252n) + 27742317777372353535851937790883648493n;

const mod = (a: bigint): bigint => ((a % P) + P) % P;

function powMod(base: bigint, exp: bigint, m: bigint): bigint {
  let result = 1n;
  let b = ((base % m) + m) % m;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return result;
}

const inv = (a: bigint): bigint => powMod(a, P - 2n, P);
export const D = mod(-121665n * inv(121666n));
const D2 = mod(2n * D);
export const SQRT_M1 = powMod(2n, (P - 1n) / 4n, P);

const isNegative = (x: bigint): boolean => (mod(x) & 1n) === 1n;
const abs = (x: bigint): bigint => {
  const v = mod(x);
  return isNegative(v) ? mod(-v) : v;
};

function sqrtRatioM1(u: bigint, v: bigint): [boolean, bigint] {
  u = mod(u);
  v = mod(v);
  const v3 = mod(mod(v * v) * v);
  const v7 = mod(mod(v3 * v3) * v);
  let r = mod(mod(u * v3) * powMod(mod(u * v7), (P - 5n) / 8n, P));
  const check = mod(mod(v * r) * r);
  const correct = check === u;
  const flipped = check === mod(-u);
  const flippedI = check === mod(-u * SQRT_M1);
  if (flipped || flippedI) r = mod(SQRT_M1 * r);
  r = abs(r);
  return [correct || flipped, r];
}

const INVSQRT_A_MINUS_D = sqrtRatioM1(1n, mod(-1n - D))[1];
// RFC 9496 section 4.2 constant, exactly as published (the odd root).
const SQRT_AD_MINUS_ONE =
  25063068953384623474111414158702152701244531502492656460079210482610430750235n;
const ONE_MINUS_D_SQ = mod(1n - D * D);
const D_MINUS_ONE_SQ = powMod(D - 1n, 2n, P);
if (powMod(SQRT_AD_MINUS_ONE, 2n, P) !== mod(-D - 1n)) throw new Error("bad ristretto constant");

export class RistrettoError extends Error {}

export function bytesToBigIntLE(bytes: Uint8Array): bigint {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]);
  return n;
}

export function bigIntToBytesLE(n: bigint, length: number): Uint8Array {
  const out = new Uint8Array(length);
  let v = n;
  for (let i = 0; i < length; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

export class Point {
  readonly x: bigint;
  readonly y: bigint;
  readonly z: bigint;
  readonly t: bigint;

  constructor(x: bigint, y: bigint, z: bigint, t: bigint) {
    this.x = mod(x);
    this.y = mod(y);
    this.z = mod(z);
    this.t = mod(t);
  }

  add(o: Point): Point {
    const a = mod((this.y - this.x) * (o.y - o.x));
    const b = mod((this.y + this.x) * (o.y + o.x));
    const c = mod(mod(this.t * D2) * o.t);
    const d = mod(this.z * 2n * o.z);
    const e = b - a;
    const f = d - c;
    const g = d + c;
    const h = b + a;
    return new Point(e * f, g * h, f * g, e * h);
  }

  neg(): Point {
    return new Point(-this.x, this.y, this.z, -this.t);
  }

  sub(o: Point): Point {
    return this.add(o.neg());
  }

  mul(k: bigint): Point {
    let e = ((k % L) + L) % L;
    let result: Point = IDENTITY;
    let addend: Point = this;
    while (e > 0n) {
      if (e & 1n) result = result.add(addend);
      addend = addend.add(addend);
      e >>= 1n;
    }
    return result;
  }

  equals(o: Point): boolean {
    return (
      mod(this.x * o.y - this.y * o.x) === 0n || mod(this.y * o.y - this.x * o.x) === 0n
    );
  }

  encode(): Uint8Array {
    const { x: x0, y: y0, z: z0, t: t0 } = this;
    const u1 = mod((z0 + y0) * (z0 - y0));
    const u2 = mod(x0 * y0);
    const [, invsqrt] = sqrtRatioM1(1n, mod(mod(u1 * u2) * u2));
    const den1 = mod(invsqrt * u1);
    const den2 = mod(invsqrt * u2);
    const zInv = mod(mod(den1 * den2) * t0);
    const ix0 = mod(x0 * SQRT_M1);
    const iy0 = mod(y0 * SQRT_M1);
    const enchanted = mod(den1 * INVSQRT_A_MINUS_D);
    const rotate = isNegative(mod(t0 * zInv));
    const x = rotate ? iy0 : x0;
    let y = rotate ? ix0 : y0;
    const denInv = rotate ? enchanted : den2;
    if (isNegative(mod(x * zInv))) y = mod(-y);
    const s = abs(mod(denInv * (z0 - y)));
    return bigIntToBytesLE(s, 32);
  }
}

export const IDENTITY = new Point(0n, 1n, 1n, 0n);

export function decode(data: Uint8Array): Point {
  if (!(data instanceof Uint8Array) || data.length !== 32) {
    throw new RistrettoError("A ristretto255 encoding must be exactly 32 bytes.");
  }
  const s = bytesToBigIntLE(data);
  if (s >= P) throw new RistrettoError("Non-canonical field encoding.");
  if (isNegative(s)) throw new RistrettoError("Negative field element.");
  const ss = mod(s * s);
  const u1 = mod(1n - ss);
  const u2 = mod(1n + ss);
  const u2Sqr = mod(u2 * u2);
  const v = mod(-mod(D * mod(u1 * u1)) - u2Sqr);
  const [wasSquare, invsqrt] = sqrtRatioM1(1n, mod(v * u2Sqr));
  const denX = mod(invsqrt * u2);
  const denY = mod(mod(invsqrt * denX) * v);
  const x = abs(mod(2n * s * denX));
  const y = mod(u1 * denY);
  const t = mod(x * y);
  if (!wasSquare || isNegative(t) || y === 0n) {
    throw new RistrettoError("Not a valid ristretto255 encoding.");
  }
  return new Point(x, y, 1n, t);
}

function mapToPoint(t: bigint): Point {
  const r = mod(mod(SQRT_M1 * t) * t);
  const u = mod((r + 1n) * ONE_MINUS_D_SQ);
  const v = mod(mod(-1n - r * D) * mod(r + D));
  const [wasSquare, s0] = sqrtRatioM1(u, v);
  const s = wasSquare ? s0 : mod(-abs(mod(s0 * t)));
  const c = wasSquare ? P - 1n : r;
  const n = mod(mod(c * mod(r - 1n)) * D_MINUS_ONE_SQ - v);
  const w0 = mod(2n * s * v);
  const w1 = mod(n * SQRT_AD_MINUS_ONE);
  const w2 = mod(1n - s * s);
  const w3 = mod(1n + s * s);
  return new Point(w0 * w3, w2 * w1, w1 * w3, w0 * w2);
}

export function fromUniformBytes(data: Uint8Array): Point {
  if (data.length !== 64) throw new RistrettoError("Expected 64 bytes.");
  const mask = (1n << 255n) - 1n;
  const r0 = (bytesToBigIntLE(data.slice(0, 32)) & mask) % P;
  const r1 = (bytesToBigIntLE(data.slice(32)) & mask) % P;
  return mapToPoint(r0).add(mapToPoint(r1));
}

export function onCurve(p: Point): boolean {
  const lhs = mod(-p.x * p.x + p.y * p.y);
  const rhs = mod(p.z * p.z + mod(D * p.t) * p.t);
  return lhs === rhs && mod(p.x * p.y - p.z * p.t) === 0n;
}

const BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202n;
const BY = 46316835694926478169428394003475163141307993866256225615783033603165251855960n;
export const BASE = new Point(BX, BY, 1n, mod(BX * BY));

export function scalarFromWide(data64: Uint8Array): bigint {
  if (data64.length !== 64) throw new RistrettoError("Expected 64 bytes.");
  return bytesToBigIntLE(data64) % L;
}

export function scalarToBytes(k: bigint): Uint8Array {
  return bigIntToBytesLE(((k % L) + L) % L, 32);
}

export function scalarFromBytes(data: Uint8Array): bigint {
  if (data.length !== 32) throw new RistrettoError("A scalar must be exactly 32 bytes.");
  const k = bytesToBigIntLE(data);
  if (k >= L) throw new RistrettoError("Non-canonical scalar.");
  return k;
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function fromHex(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || /[^0-9a-f]/i.test(hex)) throw new Error("Invalid hex.");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** Second Pedersen generator: ristretto_from_hash(SHA-512("DeadDrop/v2/pedersen/h")). */
export async function deriveGeneratorH(): Promise<Point> {
  const digest = await crypto.subtle.digest("SHA-512", new TextEncoder().encode("DeadDrop/v2/pedersen/h"));
  return fromUniformBytes(new Uint8Array(digest));
}

/** Hard-coded encoding of h; tests assert it equals deriveGeneratorH(). */
export const H = decode(fromHex("08c201e52fdabaf79823f141d71add36f75b980bc0bc1232f41680068909b922"));
