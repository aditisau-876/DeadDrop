/**
 * Pedersen VSS over a policy tree (ristretto255) — mirror of
 * backend/app/crypto/v2/pedersen.py. See that file for the construction.
 *
 * RNG order (normative): DFS preorder over operator nodes with t >= 2; at each
 * draw a_1..a_{t-1} then b_1..b_{t-1}.
 */
import { concat, encode, sha256, sha512, u64 } from "./canonical.js";
import {
  BASE as G,
  H,
  IDENTITY,
  L,
  Point,
  RistrettoError,
  decode,
  fromHex,
  scalarFromBytes,
  scalarFromWide,
  scalarToBytes,
  toHex,
} from "./ristretto255.js";
import { requirement, treeHash, validate, type PolicyNode } from "./policyTree.js";

export type Share = [bigint, bigint];
export type Rng = () => bigint;

export class VssError extends Error {}

export const commit = (v: bigint, b: bigint): Point => G.mul(v).add(H.mul(b));

const keyOf = (path: number[]): string => path.join(",");
const pathOf = (key: string): number[] => (key === "" ? [] : key.split(",").map(Number));
const comparePaths = (a: number[], b: number[]): number => {
  for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
};

export interface CommitmentTree {
  treeHash: Uint8Array;
  root: Uint8Array;
  nodes: Map<string, Uint8Array[]>;
}

export interface CommitmentTreeJson {
  tree_hash: string;
  root: string;
  nodes: Array<{ path: number[]; points: string[] }>;
}

export function commitmentTreeToJson(ct: CommitmentTree): CommitmentTreeJson {
  return {
    tree_hash: toHex(ct.treeHash),
    root: toHex(ct.root),
    nodes: [...ct.nodes.entries()]
      .map(([k, pts]) => ({ path: pathOf(k), points: pts.map(toHex) }))
      .sort((a, b) => comparePaths(a.path, b.path)),
  };
}

export function commitmentTreeFromJson(j: CommitmentTreeJson): CommitmentTree {
  return {
    treeHash: fromHex(j.tree_hash),
    root: fromHex(j.root),
    nodes: new Map(j.nodes.map((n) => [keyOf(n.path), n.points.map(fromHex)])),
  };
}

/** Cryptographic state hash (distinct from the logical policy-tree hash). */
export async function commitmentDigest(ct: CommitmentTree): Promise<Uint8Array> {
  const parts: Uint8Array[] = [];
  const paths = [...ct.nodes.keys()].map(pathOf).sort(comparePaths);
  for (const path of paths) {
    parts.push(encode(...path.map((i) => u64(i))));
    parts.push(encode(...ct.nodes.get(keyOf(path))!));
  }
  return sha256(encode("DeadDrop/v2/commitment-tree", ct.treeHash, ct.root, ...parts));
}

function polynomialNodes(tree: PolicyNode): Map<string, number> {
  const out = new Map<string, number>();
  const walk = (node: PolicyNode, path: number[]): void => {
    if (node.type === "LEAF") return;
    const t = requirement(node);
    if (t >= 2) out.set(keyOf(path), t);
    node.children.forEach((c, i) => walk(c, [...path, i]));
  };
  walk(tree, []);
  return out;
}

const bytesEqual = (a: Uint8Array, b: Uint8Array): boolean =>
  a.length === b.length && a.every((v, i) => v === b[i]);

// ------------------------------------------------------------------ dealing
export async function deal(
  tree: PolicyNode,
  secret: bigint,
  blinding: bigint,
  rng: Rng,
): Promise<{ ct: CommitmentTree; shares: Map<number, Share> }> {
  validate(tree);
  const shares = new Map<number, Share>();
  const nodes = new Map<string, Uint8Array[]>();
  let counter = 0;

  const walk = (node: PolicyNode, path: number[], v: bigint, b: bigint): void => {
    if (node.type === "LEAF") {
      shares.set(counter++, [v, b]);
      return;
    }
    const t = requirement(node);
    if (t === 1) {
      node.children.forEach((c, i) => walk(c, [...path, i], v, b));
      return;
    }
    const a = Array.from({ length: t - 1 }, () => rng() % L);
    const bb = Array.from({ length: t - 1 }, () => rng() % L);
    nodes.set(keyOf(path), a.map((aj, j) => commit(aj, bb[j]).encode()));
    node.children.forEach((child, i) => {
      const x = BigInt(i + 1);
      let fv = v;
      let fb = b;
      let power = 1n;
      for (let j = 0; j < t - 1; j++) {
        power = (power * x) % L;
        fv = (fv + a[j] * power) % L;
        fb = (fb + bb[j] * power) % L;
      }
      walk(child, [...path, i], fv, fb);
    });
  };

  const s = ((secret % L) + L) % L;
  const r = ((blinding % L) + L) % L;
  walk(tree, [], s, r);
  return { ct: { treeHash: await treeHash(tree), root: commit(s, r).encode(), nodes }, shares };
}

// ------------------------------------------------------------- verification
export async function validateStructure(ct: CommitmentTree, tree: PolicyNode): Promise<void> {
  if (!bytesEqual(ct.treeHash, await treeHash(tree))) {
    throw new VssError("Commitment tree was created for a different policy tree.");
  }
  const expected = polynomialNodes(tree);
  const have = new Set(ct.nodes.keys());
  if (have.size !== expected.size || [...expected.keys()].some((k) => !have.has(k))) {
    throw new VssError("Commitment tree nodes do not match the policy tree.");
  }
  try {
    decode(ct.root);
    for (const [key, t] of expected) {
      const pts = ct.nodes.get(key)!;
      if (pts.length !== t - 1) throw new VssError("Wrong number of coefficient commitments.");
      pts.forEach((p) => decode(p));
    }
  } catch (e) {
    if (e instanceof RistrettoError) throw new VssError(`Malformed ristretto255 point: ${e.message}`);
    throw e;
  }
}

export async function leafCommitments(ct: CommitmentTree, tree: PolicyNode): Promise<Map<number, Point>> {
  await validateStructure(ct, tree);
  const out = new Map<number, Point>();
  let counter = 0;
  const walk = (node: PolicyNode, path: number[], c0: Point): void => {
    if (node.type === "LEAF") {
      out.set(counter++, c0);
      return;
    }
    const t = requirement(node);
    if (t === 1) {
      node.children.forEach((c, i) => walk(c, [...path, i], c0));
      return;
    }
    const pts = ct.nodes.get(keyOf(path))!.map((p) => decode(p));
    node.children.forEach((child, i) => {
      const x = BigInt(i + 1);
      let e = c0;
      let power = 1n;
      for (let j = 0; j < t - 1; j++) {
        power = (power * x) % L;
        e = e.add(pts[j].mul(power));
      }
      walk(child, [...path, i], e);
    });
  };
  walk(tree, [], decode(ct.root));
  return out;
}

export async function verifyLeafShare(
  ct: CommitmentTree,
  tree: PolicyNode,
  leafIndex: number,
  share: Share,
): Promise<boolean> {
  const expected = (await leafCommitments(ct, tree)).get(leafIndex);
  if (!expected) return false;
  const [y, yb] = share;
  if (y < 0n || y >= L || yb < 0n || yb >= L) return false;
  return commit(y, yb).equals(expected);
}

// ----------------------------------------------------------- reconstruction
const modInv = (a: bigint): bigint => {
  let result = 1n;
  let base = ((a % L) + L) % L;
  let e = L - 2n;
  while (e > 0n) {
    if (e & 1n) result = (result * base) % L;
    base = (base * base) % L;
    e >>= 1n;
  }
  return result;
};

function lagrangeAtZero(xs: bigint[]): bigint[] {
  return xs.map((xk, k) => {
    let num = 1n;
    let den = 1n;
    xs.forEach((xm, m) => {
      if (m !== k) {
        num = (num * xm) % L;
        den = (((den * (xm - xk)) % L) + L) % L;
      }
    });
    return (num * modInv(den)) % L;
  });
}

/** Qualified selection among `available` leaves: {leaf -> lambda}, or null. */
export function selection(tree: PolicyNode, available: ReadonlySet<number>): Map<number, bigint> | null {
  let counter = 0;
  const walk = (node: PolicyNode): Map<number, bigint> | null => {
    if (node.type === "LEAF") {
      const idx = counter++;
      return available.has(idx) ? new Map([[idx, 1n]]) : null;
    }
    const t = requirement(node);
    const results: Array<[bigint, Map<number, bigint>]> = [];
    node.children.forEach((child, i) => {
      const r = walk(child); // always advances the leaf counter
      if (r && results.length < t) results.push([BigInt(i + 1), r]);
    });
    if (results.length < t) return null;
    if (t === 1) return results[0][1];
    const coefs = lagrangeAtZero(results.map(([x]) => x));
    const merged = new Map<number, bigint>();
    results.forEach(([, sub], k) => sub.forEach((c, leaf) => merged.set(leaf, (c * coefs[k]) % L)));
    return merged;
  };
  return walk(tree);
}

export function reconstruct(tree: PolicyNode, shares: ReadonlyMap<number, Share>): Share {
  const sel = selection(tree, new Set(shares.keys()));
  if (!sel) throw new VssError("The supplied shares do not satisfy the policy.");
  let s = 0n;
  let r = 0n;
  sel.forEach((c, i) => {
    s = (s + c * shares.get(i)![0]) % L;
    r = (r + c * shares.get(i)![1]) % L;
  });
  return [s, r];
}

export async function reconstructVerified(
  ct: CommitmentTree,
  tree: PolicyNode,
  shares: ReadonlyMap<number, Share>,
): Promise<Share> {
  const expected = await leafCommitments(ct, tree);
  const bad = [...shares.entries()]
    .filter(([i, [y, yb]]) => !expected.has(i) || !commit(y, yb).equals(expected.get(i)!))
    .map(([i]) => i);
  if (bad.length) throw new VssError(`Share verification failed for leaves ${bad.sort((a, b) => a - b)}.`);
  const [s, r] = reconstruct(tree, shares);
  if (!bytesEqual(commit(s, r).encode(), ct.root)) {
    throw new VssError("Reconstructed secret does not open the root commitment.");
  }
  return [s, r];
}

// ------------------------------------------------- combine (refresh / redist)
export async function combine(cts: CommitmentTree[], tree: PolicyNode): Promise<CommitmentTree> {
  if (!cts.length) throw new VssError("Nothing to combine.");
  for (const ct of cts) await validateStructure(ct, tree);
  let root = IDENTITY;
  for (const ct of cts) root = root.add(decode(ct.root));
  const nodes = new Map<string, Uint8Array[]>();
  for (const [key, first] of cts[0].nodes) {
    let acc: Point[] = first.map(() => IDENTITY);
    for (const ct of cts) acc = acc.map((a, j) => a.add(decode(ct.nodes.get(key)![j])));
    nodes.set(key, acc.map((p) => p.encode()));
  }
  return { treeHash: cts[0].treeHash, root: root.encode(), nodes };
}

export function addShares(a: ReadonlyMap<number, Share>, b: ReadonlyMap<number, Share>): Map<number, Share> {
  if (a.size !== b.size || [...a.keys()].some((k) => !b.has(k))) {
    throw new VssError("Share sets cover different leaves.");
  }
  const out = new Map<number, Share>();
  a.forEach(([y, yb], i) => out.set(i, [(y + b.get(i)![0]) % L, (yb + b.get(i)![1]) % L]));
  return out;
}

// ------------------------------------------------------------------ refresh
export const refreshContribution = (tree: PolicyNode, rng: Rng) => deal(tree, 0n, 0n, rng);

export async function verifyRefreshContribution(ct: CommitmentTree, tree: PolicyNode): Promise<void> {
  await validateStructure(ct, tree);
  if (!decode(ct.root).equals(IDENTITY)) throw new VssError("Refresh contribution does not commit to zero.");
}

// ------------------------------------------------------------ redistribution
export async function redistributionDeal(
  oldTree: PolicyNode,
  oldCt: CommitmentTree,
  leafIndex: number,
  oldShare: Share,
  coefficient: bigint,
  newTree: PolicyNode,
  rng: Rng,
) {
  if (!(await verifyLeafShare(oldCt, oldTree, leafIndex, oldShare))) {
    throw new VssError("The dealer's own old share does not verify.");
  }
  return deal(newTree, (coefficient * oldShare[0]) % L, (coefficient * oldShare[1]) % L, rng);
}

export async function verifyRedistributionDealing(
  oldTree: PolicyNode,
  oldCt: CommitmentTree,
  leafIndex: number,
  coefficient: bigint,
  newTree: PolicyNode,
  dealing: CommitmentTree,
): Promise<void> {
  await validateStructure(dealing, newTree);
  const expected = (await leafCommitments(oldCt, oldTree)).get(leafIndex)!.mul(coefficient);
  if (!decode(dealing.root).equals(expected)) {
    throw new VssError("Dealer committed to a value other than its old share term.");
  }
}

export async function finishRedistribution(
  oldTree: PolicyNode,
  oldCt: CommitmentTree,
  dealerLeaves: number[],
  newTree: PolicyNode,
  dealings: Array<{ ct: CommitmentTree; shares: Map<number, Share> }>,
): Promise<{ ct: CommitmentTree; shares: Array<Map<number, Share>> }> {
  const sel = selection(oldTree, new Set(dealerLeaves));
  if (!sel || sel.size !== dealerLeaves.length || dealerLeaves.some((l) => !sel.has(l))) {
    throw new VssError("Dealer set is not a minimal qualified selection.");
  }
  for (let k = 0; k < dealerLeaves.length; k++) {
    await verifyRedistributionDealing(oldTree, oldCt, dealerLeaves[k], sel.get(dealerLeaves[k])!, newTree, dealings[k].ct);
  }
  const ct = await combine(dealings.map((d) => d.ct), newTree);
  if (!bytesEqual(ct.root, oldCt.root)) {
    throw new VssError("Redistributed root does not equal the original root commitment.");
  }
  return { ct, shares: dealings.map((d) => d.shares) };
}

// ------------------------------------------------------ proof of knowledge
async function challenge(ctx: Uint8Array, E: Uint8Array, T_: Uint8Array): Promise<bigint> {
  return scalarFromWide(await sha512(encode("DeadDrop/v2/pok", ctx, E, T_)));
}

export async function pokProve(E: Point, share: Share, ctx: Uint8Array, rng: Rng): Promise<Uint8Array> {
  const a = rng() % L;
  const b = rng() % L;
  const T_ = commit(a, b);
  const c = await challenge(ctx, E.encode(), T_.encode());
  const z1 = (a + c * share[0]) % L;
  const z2 = (b + c * share[1]) % L;
  return concat(T_.encode(), scalarToBytes(z1), scalarToBytes(z2));
}

export async function pokVerify(E: Point, proof: Uint8Array, ctx: Uint8Array): Promise<boolean> {
  if (proof.length !== 96) return false;
  try {
    const T_ = decode(proof.slice(0, 32));
    const z1 = scalarFromBytes(proof.slice(32, 64));
    const z2 = scalarFromBytes(proof.slice(64, 96));
    const c = await challenge(ctx, E.encode(), T_.encode());
    return commit(z1, z2).equals(T_.add(E.mul(c)));
  } catch (e) {
    if (e instanceof RistrettoError) return false;
    throw e;
  }
}
