import { useMemo, useState, type ReactElement } from "react";
import {
  canReconstruct,
  minimumApprovals,
  validateTree,
  type PolicyNode,
} from "../lib/crypto/policySharing";

export interface BuilderTrustee {
  id: string;
  name: string;
}

interface Props {
  trustees: BuilderTrustee[]; // the trustees selected for this policy
  tree: PolicyNode;
  onChange: (tree: PolicyNode) => void;
}

type Path = number[];
type Operator = "AND" | "OR" | "THRESHOLD";

export function defaultTree(trustees: BuilderTrustee[]): PolicyNode {
  return {
    type: "AND",
    children: trustees.map((t) => ({ type: "LEAF", trustee_id: t.id })),
  };
}

function collectLeaves(node: PolicyNode, out: string[] = []): string[] {
  if (node.type === "LEAF") out.push(node.trustee_id);
  else node.children.forEach((child) => collectLeaves(child, out));
  return out;
}

function update(node: PolicyNode, path: Path, fn: (n: PolicyNode) => PolicyNode | null): PolicyNode | null {
  if (path.length === 0) return fn(node);
  if (node.type === "LEAF") return node;
  const [head, ...rest] = path;
  const children: PolicyNode[] = [];
  node.children.forEach((child, index) => {
    if (index !== head) return void children.push(child);
    const next = update(child, rest, fn);
    if (next) children.push(next);
  });
  return { ...node, children } as PolicyNode;
}

function setOperator(node: PolicyNode, type: Operator): PolicyNode {
  if (node.type === "LEAF") return node;
  const children = node.children;
  if (type === "THRESHOLD") {
    const current = node.type === "THRESHOLD" ? node.threshold : Math.min(2, children.length);
    return { type, threshold: Math.max(1, Math.min(current, children.length)), children };
  }
  return { type, children };
}

export function PolicyBuilder({ trustees, tree, onChange }: Props) {
  const names = useMemo(() => new Map(trustees.map((t) => [t.id, t.name])), [trustees]);
  const used = useMemo(() => new Set(collectLeaves(tree)), [tree]);
  const unused = trustees.filter((t) => !used.has(t.id));
  const [approved, setApproved] = useState<Set<string>>(new Set());

  const problem = useMemo(() => {
    try {
      validateTree(tree, trustees.map((t) => t.id));
      return "";
    } catch (error) {
      return error instanceof Error ? error.message : "Invalid policy tree.";
    }
  }, [tree, trustees]);

  const edit = (path: Path, fn: (n: PolicyNode) => PolicyNode | null) => {
    const next = update(tree, path, fn);
    if (next) onChange(next);
  };

  function renderNode(node: PolicyNode, path: Path): ReactElement {
    if (node.type === "LEAF") {
      return (
        <div className="pb-leaf" key={path.join(".")}>
          <span>
            {names.get(node.trustee_id) ?? "Unknown trustee"} <code>{node.trustee_id.slice(0, 8)}…</code>
          </span>
          {path.length > 0 && (
            <button type="button" className="pb-btn" onClick={() => edit(path, () => null)}>
              REMOVE
            </button>
          )}
        </div>
      );
    }
    return (
      <div className="pb-node" key={path.join(".") || "root"}>
        <div className="pb-head">
          <select
            aria-label="Operator"
            value={node.type}
            onChange={(event) => edit(path, (n) => setOperator(n, event.target.value as Operator))}
          >
            <option value="AND">ALL of (AND)</option>
            <option value="OR">ANY of (OR)</option>
            <option value="THRESHOLD">AT LEAST N of</option>
          </select>
          {node.type === "THRESHOLD" && (
            <input
              aria-label="Threshold"
              type="number"
              min={1}
              max={node.children.length}
              value={node.threshold}
              onChange={(event) =>
                edit(path, (n) =>
                  n.type === "THRESHOLD" ? { ...n, threshold: Number(event.target.value) } : n,
                )
              }
            />
          )}
          {unused.length > 0 && (
            <select
              aria-label="Add trustee"
              value=""
              onChange={(event) => {
                const id = event.target.value;
                if (id) edit(path, (n) => (n.type === "LEAF" ? n : { ...n, children: [...n.children, { type: "LEAF", trustee_id: id }] }));
              }}
            >
              <option value="">+ Add trustee</option>
              {unused.map((t) => (
                <option key={t.id} value={t.id}>{t.name}</option>
              ))}
            </select>
          )}
          <button
            type="button"
            className="pb-btn"
            onClick={() =>
              edit(path, (n) =>
                n.type === "LEAF" ? n : { ...n, children: [...n.children, { type: "AND", children: [] }] },
              )
            }
          >
            + GROUP
          </button>
          {path.length > 0 && (
            <button type="button" className="pb-btn" onClick={() => edit(path, () => null)}>
              REMOVE GROUP
            </button>
          )}
        </div>
        <div className="pb-children">
          {node.children.length === 0 && <span className="muted">Empty group — add trustees to it.</span>}
          {node.children.map((child, index) => renderNode(child, [...path, index]))}
        </div>
      </div>
    );
  }

  const satisfied = !problem && canReconstruct(tree, approved);

  return (
    <div className="pb">
      {renderNode(tree, [])}

      {problem ? (
        <div className="auth-error" role="alert">{problem}</div>
      ) : (
        <div className="row">
          <span>Smallest authorised set</span>
          <strong>{minimumApprovals(tree)} trustee{minimumApprovals(tree) === 1 ? "" : "s"}</strong>
        </div>
      )}

      <div className="pb-explorer">
        <small className="eyebrow">AUTHORISATION EXPLORER</small>
        <p className="muted" style={{ margin: 0 }}>
          Tick the trustees who approve to see whether this policy would authorise recovery. The same rule decides
          who can rebuild the encryption key.
        </p>
        <div className="pb-chips">
          {trustees.map((t) => (
            <button
              type="button"
              key={t.id}
              className="pb-chip"
              aria-pressed={approved.has(t.id)}
              onClick={() =>
                setApproved((current) => {
                  const next = new Set(current);
                  if (next.has(t.id)) next.delete(t.id);
                  else next.add(t.id);
                  return next;
                })
              }
            >
              {t.name}
            </button>
          ))}
        </div>
        {!problem && (
          <div className={`pb-verdict ${satisfied ? "yes" : "no"}`} role="status">
            <span>{approved.size} approving</span>
            <strong>{satisfied ? "Recovery authorised" : "Not authorised"}</strong>
          </div>
        )}
      </div>
    </div>
  );
}
