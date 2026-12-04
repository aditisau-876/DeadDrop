/**
 * Policy trees for DeadDrop v2 (mirror of backend/app/crypto/v2/policy_tree.py).
 * A policy is a monotone Boolean formula over trustee approvals; a trustee may
 * appear in any number of leaves.
 */
import { encode, sha256, u64 } from "./canonical.js";

export type PolicyNode =
  | { type: "LEAF"; trustee_id: string }
  | { type: "AND"; children: PolicyNode[] }
  | { type: "OR"; children: PolicyNode[] }
  | { type: "THRESHOLD"; threshold: number; children: PolicyNode[] };

export const MAX_TRUSTEES = 32;
export const MAX_LEAVES = 64;
export const MAX_DEPTH = 12;
export const MAX_CHILDREN = 20;
const MAX_MINIMAL_SETS = 20000;

export class PolicyError extends Error {}

export function requirement(node: PolicyNode): number {
  if (node.type === "LEAF") throw new PolicyError("A leaf has no requirement.");
  if (node.type === "AND") return node.children.length;
  if (node.type === "OR") return 1;
  return node.threshold;
}

export function validate(tree: PolicyNode, trusteeIds?: string[]): string[] {
  const leaves: string[] = [];
  const walk = (node: unknown, depth: number): void => {
    if (depth > MAX_DEPTH) throw new PolicyError("Policy tree is too deep.");
    if (!node || typeof node !== "object") throw new PolicyError("Every policy node must be an object.");
    const n = node as Record<string, unknown>;
    if (n.type === "LEAF") {
      if (typeof n.trustee_id !== "string" || !n.trustee_id) throw new PolicyError("LEAF nodes require a trustee_id.");
      leaves.push(n.trustee_id);
      if (leaves.length > MAX_LEAVES) throw new PolicyError("Too many leaves.");
      return;
    }
    if (n.type !== "AND" && n.type !== "OR" && n.type !== "THRESHOLD") throw new PolicyError("Unsupported node type.");
    const children = n.children;
    if (!Array.isArray(children) || children.length < 1 || children.length > MAX_CHILDREN) {
      throw new PolicyError(`${n.type} requires 1..${MAX_CHILDREN} children.`);
    }
    if (n.type === "THRESHOLD") {
      const t = n.threshold;
      if (typeof t !== "number" || !Number.isInteger(t) || t < 1 || t > children.length) {
        throw new PolicyError("THRESHOLD must be between 1 and the child count.");
      }
    }
    children.forEach((c) => walk(c, depth + 1));
  };
  walk(tree, 1);
  const distinct = new Set(leaves);
  if (distinct.size > MAX_TRUSTEES) throw new PolicyError("Too many distinct trustees.");
  if (trusteeIds) {
    const members = new Set(trusteeIds);
    for (const t of distinct) if (!members.has(t)) throw new PolicyError("A leaf names a trustee that is not a member.");
    if (members.size !== distinct.size) throw new PolicyError("Every member must be referenced by at least one leaf.");
  }
  return leaves;
}

export interface LeafInfo {
  index: number;
  trusteeId: string;
  path: number[];
}

export function leavesOf(tree: PolicyNode): LeafInfo[] {
  const out: LeafInfo[] = [];
  const walk = (node: PolicyNode, path: number[]): void => {
    if (node.type === "LEAF") {
      out.push({ index: out.length, trusteeId: node.trustee_id, path });
      return;
    }
    node.children.forEach((c, i) => walk(c, [...path, i]));
  };
  walk(tree, []);
  return out;
}

export function trusteesOf(tree: PolicyNode): string[] {
  const seen: string[] = [];
  for (const leaf of leavesOf(tree)) if (!seen.includes(leaf.trusteeId)) seen.push(leaf.trusteeId);
  return seen;
}

export function leavesByTrustee(tree: PolicyNode): Map<string, number[]> {
  const out = new Map<string, number[]>();
  for (const leaf of leavesOf(tree)) out.set(leaf.trusteeId, [...(out.get(leaf.trusteeId) ?? []), leaf.index]);
  return out;
}

function encodeNode(node: PolicyNode): Uint8Array {
  if (node.type === "LEAF") return encode(new Uint8Array([0]), node.trustee_id);
  const tag = node.type === "AND" ? 1 : node.type === "OR" ? 2 : 3;
  return encode(
    new Uint8Array([tag]),
    u64(node.type === "THRESHOLD" ? node.threshold : 0),
    u64(node.children.length),
    ...node.children.map(encodeNode),
  );
}

/** Hash of the logical policy structure (NOT the commitment tree). */
export async function treeHash(tree: PolicyNode): Promise<Uint8Array> {
  return sha256(encode("DeadDrop/v2/tree", encodeNode(tree)));
}

export function evaluate(tree: PolicyNode, approved: ReadonlySet<string>): boolean {
  if (tree.type === "LEAF") return approved.has(tree.trustee_id);
  return tree.children.filter((c) => evaluate(c, approved)).length >= requirement(tree);
}

function* combinations(n: number, k: number, start = 0, prefix: number[] = []): Generator<number[]> {
  if (prefix.length === k) {
    yield prefix;
    return;
  }
  for (let i = start; i < n; i++) yield* combinations(n, k, i + 1, [...prefix, i]);
}

export function minimalQualifiedSets(tree: PolicyNode): string[][] {
  const minimise = (sets: Set<string>[]): Set<string>[] => {
    const key = (s: Set<string>) => [...s].sort().join("\u0000");
    const unique = [...new Map(sets.map((s) => [key(s), s])).values()].sort(
      (a, b) => a.size - b.size || (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0),
    );
    const kept: Set<string>[] = [];
    for (const s of unique) {
      if (!kept.some((k) => [...k].every((x) => s.has(x)))) kept.push(s);
    }
    return kept;
  };
  const walk = (node: PolicyNode): Set<string>[] => {
    if (node.type === "LEAF") return [new Set([node.trustee_id])];
    const childSets = node.children.map(walk);
    const combos: Set<string>[] = [];
    for (const chosen of combinations(childSets.length, requirement(node))) {
      let partial: Set<string>[] = [new Set()];
      for (const idx of chosen) {
        const next: Set<string>[] = [];
        for (const a of partial) for (const b of childSets[idx]) next.push(new Set([...a, ...b]));
        partial = next;
        if (partial.length > MAX_MINIMAL_SETS) throw new PolicyError("Policy is too complex to analyse.");
      }
      combos.push(...partial);
    }
    return minimise(combos);
  };
  return walk(tree)
    .map((s) => [...s].sort())
    .sort((a, b) => a.join(",").localeCompare(b.join(",")));
}

export const minimumApprovals = (tree: PolicyNode): number =>
  Math.min(...minimalQualifiedSets(tree).map((s) => s.length));

/** Leaves whose share a zero-sharing can never change (they hold the root secret). */
export function refreshImmuneLeaves(tree: PolicyNode): number[] {
  const immune: number[] = [];
  let counter = 0;
  const walk = (node: PolicyNode, replicated: boolean): void => {
    if (node.type === "LEAF") {
      if (replicated) immune.push(counter);
      counter += 1;
      return;
    }
    const here = replicated && requirement(node) === 1;
    node.children.forEach((c) => walk(c, here));
  };
  walk(tree, true);
  return immune;
}

export const singletonQualifiedTrustees = (tree: PolicyNode): string[] =>
  trusteesOf(tree).filter((t) => evaluate(tree, new Set([t])));

export interface RevocationAssessment {
  trustee: string;
  singletonQualified: boolean;
  rekeyRequired: boolean;
  canRedistribute: boolean;
  highestStateWithoutRekey: "CONTRACT_REVOKED" | "REDISTRIBUTED";
  cryptographicallyRevokedWithoutRekey: false;
  blocked: boolean;
}

export function assessRevocation(tree: PolicyNode, trustee: string, hostile = false): RevocationAssessment {
  const all = trusteesOf(tree);
  if (!all.includes(trustee)) throw new PolicyError("Unknown trustee.");
  const remaining = new Set(all.filter((t) => t !== trustee));
  const singleton = singletonQualifiedTrustees(tree).includes(trustee);
  const canRedistribute = evaluate(tree, remaining);
  return {
    trustee,
    singletonQualified: singleton,
    rekeyRequired: singleton || hostile,
    canRedistribute,
    highestStateWithoutRekey: canRedistribute ? "REDISTRIBUTED" : "CONTRACT_REVOKED",
    cryptographicallyRevokedWithoutRekey: false,
    blocked: !canRedistribute,
  };
}

/** A2: valid refresh contributions must come from a qualified set. */
export const refreshQuorumOk = (tree: PolicyNode, contributors: Iterable<string>): boolean =>
  evaluate(tree, new Set(contributors));

/** R3: every distinct leaf holder of the NEW tree, retained trustees included. */
export const requiredAckTrustees = (newTree: PolicyNode): string[] => trusteesOf(newTree);
