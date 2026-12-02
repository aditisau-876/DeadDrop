/**
 * Policy-bound secret sharing (recursive Shamir over the policy tree).
 *
 * Mirrors backend/app/crypto/policy_sharing.py byte-for-byte on the wire.
 *
 *   LEAF       -> the node secret goes to that trustee
 *   OR         -> every child receives the node secret
 *   AND        -> n-of-n Shamir between the children
 *   THRESHOLD  -> t-of-n Shamir between the children
 *
 * The cryptography therefore enforces exactly the access structure that the
 * on-chain policy program evaluates; a flat t-of-n split cannot.
 */

export const TREE_SHARE_SCHEME = "deaddrop-tree-v1";

const MAX_NODES = 100;
const MAX_DEPTH = 12;
const MAX_CHILDREN = 20;

export type PolicyNode =
  | { type: "LEAF"; trustee_id: string }
  | { type: "AND" | "OR"; children: PolicyNode[] }
  | { type: "THRESHOLD"; threshold: number; children: PolicyNode[] };

export interface ReleasedShare {
  trusteeId: string;
  value: string;
}

// ---------------------------------------------------------------- GF(2^8)
function mul(a: number, b: number): number {
  let result = 0;
  while (b) {
    if (b & 1) result ^= a;
    const high = a & 0x80;
    a = (a << 1) & 0xff;
    if (high) a ^= 0x1b;
    b >>>= 1;
  }
  return result;
}

function inv(a: number): number {
  if (a === 0) throw new Error("Zero has no inverse in GF(256).");
  let result = 1;
  let base = a;
  let exp = 254;
  while (exp) {
    if (exp & 1) result = mul(result, base);
    base = mul(base, base);
    exp >>>= 1;
  }
  return result;
}

function shamirSplit(secret: Uint8Array, threshold: number, count: number): Uint8Array[] {
  if (!(threshold >= 1 && threshold <= count && count <= MAX_CHILDREN)) {
    throw new Error("Invalid threshold or child count.");
  }
  if (threshold === 1) return Array.from({ length: count }, () => secret.slice());

  const coefficients = Array.from({ length: secret.length }, () =>
    crypto.getRandomValues(new Uint8Array(threshold - 1)),
  );
  const shares: Uint8Array[] = [];
  for (let x = 1; x <= count; x++) {
    const y = new Uint8Array(secret.length);
    for (let i = 0; i < secret.length; i++) {
      let value = secret[i];
      let power = x;
      for (const coefficient of coefficients[i]) {
        value ^= mul(coefficient, power);
        power = mul(power, x);
      }
      y[i] = value;
    }
    shares.push(y);
  }
  return shares;
}

function interpolateAtZero(points: Array<[number, Uint8Array]>): Uint8Array {
  if (new Set(points.map(([x]) => x)).size !== points.length) {
    throw new Error("Duplicate share coordinates.");
  }
  const length = points[0][1].length;
  if (points.some(([, y]) => y.length !== length)) throw new Error("Share lengths do not match.");
  const out = new Uint8Array(length);
  points.forEach(([xi, yi], i) => {
    let coefficient = 1;
    points.forEach(([xj], j) => {
      if (i !== j) coefficient = mul(coefficient, mul(xj, inv(xi ^ xj)));
    });
    for (let k = 0; k < length; k++) out[k] ^= mul(yi[k], coefficient);
  });
  return out;
}

// ---------------------------------------------------------------- encoding
function b64encode(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

function b64decode(value: string): Uint8Array {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(value) || value.length % 4 !== 0) {
    throw new Error("Invalid Base64 data.");
  }
  const bin = atob(value);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function sortKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value && typeof value === "object") {
    const obj = value as Record<string, unknown>;
    return Object.fromEntries(
      Object.keys(obj)
        .sort()
        .map((key) => [key, sortKeys(obj[key])]),
    );
  }
  return value;
}

export async function canonicalTreeHash(tree: PolicyNode): Promise<string> {
  const json = JSON.stringify(sortKeys(tree)); // compact, sorted keys == Python canonical form
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(json));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

// ---------------------------------------------------------------- tree helpers
function requirement(node: PolicyNode): number {
  if (node.type === "AND") return node.children.length;
  if (node.type === "OR") return 1;
  if (node.type === "THRESHOLD") return node.threshold;
  throw new Error("Unsupported policy node type.");
}

export function validateTree(tree: PolicyNode, trusteeIds: string[]): string[] {
  const allowed = new Set(trusteeIds);
  const leaves: string[] = [];
  let nodes = 0;

  const walk = (node: PolicyNode, depth: number): void => {
    nodes += 1;
    if (nodes > MAX_NODES || depth > MAX_DEPTH) throw new Error("Policy tree is too large or too deeply nested.");
    if (!node || typeof node !== "object") throw new Error("Every policy node must be an object.");
    if (node.type === "LEAF") {
      if (typeof node.trustee_id !== "string" || !node.trustee_id) throw new Error("LEAF nodes require a trustee_id.");
      if (leaves.includes(node.trustee_id)) throw new Error(`Trustee ${node.trustee_id} appears more than once.`);
      if (!allowed.has(node.trustee_id)) throw new Error(`Trustee ${node.trustee_id} is not assigned to this policy.`);
      leaves.push(node.trustee_id);
      return;
    }
    if (node.type !== "AND" && node.type !== "OR" && node.type !== "THRESHOLD") {
      throw new Error("Unsupported policy node type.");
    }
    if (!Array.isArray(node.children) || node.children.length < 1 || node.children.length > MAX_CHILDREN) {
      throw new Error(`${node.type} requires 1..${MAX_CHILDREN} children.`);
    }
    if (node.type === "THRESHOLD") {
      const t = node.threshold;
      if (!Number.isInteger(t) || t < 1 || t > node.children.length) {
        throw new Error("THRESHOLD must be between 1 and the child count.");
      }
    }
    node.children.forEach((child) => walk(child, depth + 1));
  };

  walk(tree, 1);
  if (leaves.length !== allowed.size) {
    throw new Error("The policy tree must reference every assigned trustee exactly once.");
  }
  return leaves;
}

/** Smallest number of trustees that can satisfy the tree (display value). */
export function minimumApprovals(node: PolicyNode): number {
  if (node.type === "LEAF") return 1;
  const costs = node.children.map(minimumApprovals).sort((a, b) => a - b);
  return costs.slice(0, requirement(node)).reduce((a, b) => a + b, 0);
}

/** Pure access-structure check - no secret material involved. */
export function canReconstruct(node: PolicyNode, available: ReadonlySet<string>): boolean {
  if (node.type === "LEAF") return available.has(node.trustee_id);
  const ok = node.children.filter((child) => canReconstruct(child, available)).length;
  return ok >= requirement(node);
}

export function isTreeShare(value: string): boolean {
  try {
    const item = JSON.parse(value) as { scheme?: unknown };
    return typeof item === "object" && item !== null && item.scheme === TREE_SHARE_SCHEME;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------- public API
export async function splitSecretByPolicy(
  secret: Uint8Array,
  tree: PolicyNode,
  trusteeIds: string[],
): Promise<Map<string, string>> {
  if (secret.length === 0) throw new Error("Secret cannot be empty.");
  validateTree(tree, trusteeIds);
  const treeHash = await canonicalTreeHash(tree);
  const leafValues = new Map<string, Uint8Array>();

  const share = (node: PolicyNode, value: Uint8Array): void => {
    if (node.type === "LEAF") {
      leafValues.set(node.trustee_id, value);
      return;
    }
    const parts = shamirSplit(value, requirement(node), node.children.length);
    node.children.forEach((child, index) => share(child, parts[index]));
  };
  share(tree, secret.slice());

  const out = new Map<string, string>();
  for (const [trusteeId, value] of leafValues) {
    out.set(
      trusteeId,
      JSON.stringify({ scheme: TREE_SHARE_SCHEME, trustee_id: trusteeId, tree: treeHash, y: b64encode(value) }),
    );
  }
  return out;
}

/** Rebuild the secret; throws if the released shares do not satisfy the policy. */
export async function reconstructSecretByPolicy(
  tree: PolicyNode,
  shares: ReleasedShare[],
): Promise<Uint8Array> {
  const treeHash = await canonicalTreeHash(tree);
  const parsed = new Map<string, Uint8Array>();

  for (const released of shares) {
    let item: { scheme?: unknown; trustee_id?: unknown; tree?: unknown; y?: unknown };
    try {
      item = JSON.parse(released.value);
    } catch {
      throw new Error("Invalid DeadDrop policy share.");
    }
    if (item.scheme !== TREE_SHARE_SCHEME || typeof item.trustee_id !== "string" || typeof item.y !== "string") {
      throw new Error("Invalid DeadDrop policy share.");
    }
    if (item.tree !== treeHash) throw new Error("Share was created for a different policy tree.");
    if (item.trustee_id !== released.trusteeId) throw new Error("Share belongs to a different trustee.");
    if (parsed.has(item.trustee_id)) throw new Error("Duplicate trustee share supplied.");
    const y = b64decode(item.y);
    if (y.length === 0) throw new Error("Invalid DeadDrop policy share.");
    parsed.set(item.trustee_id, y);
  }

  const rebuild = (node: PolicyNode): Uint8Array | null => {
    if (node.type === "LEAF") return parsed.get(node.trustee_id) ?? null;
    const need = requirement(node);
    const points: Array<[number, Uint8Array]> = [];
    for (let index = 0; index < node.children.length && points.length < need; index++) {
      const result = rebuild(node.children[index]);
      if (result) points.push([index + 1, result]);
    }
    if (points.length < need) return null;
    return need === 1 ? points[0][1] : interpolateAtZero(points);
  };

  const secret = rebuild(tree);
  if (!secret) throw new Error("The supplied shares do not satisfy the policy.");
  return secret;
}
