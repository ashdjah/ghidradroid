/**
 * Builds a small, deterministic call graph around one method or function from
 * the project's cross-reference index. Edges are direct call xrefs; the graph
 * is capped so large projects stay usable.
 */

import type { XrefEntry } from './analyze';

export interface CallGraphNode {
  key: string;
  label: string;
  /** 0 = root, 1 = direct caller/callee, 2 = caller/callee of a direct node. */
  depth: number;
  /** True when the node is defined in the opened project. */
  inProject: boolean;
  callers: number;
  callees: number;
}

export interface CallGraphEdge {
  from: string;
  to: string;
  count: number;
}

export interface CallGraph {
  root: CallGraphNode;
  callers: CallGraphNode[];
  callees: CallGraphNode[];
  edges: CallGraphEdge[];
  truncated: boolean;
}

export interface CallGraphOptions {
  /** Number of caller/callee layers to include (1 or 2). Default 1. */
  depth?: number;
  /** Maximum unique nodes per side. Default 16. */
  maxNodes?: number;
  /** Hard cap across both sides, including depth-2 nodes. Default 48. */
  maxTotalNodes?: number;
}

/** Minimal part of XrefIndex needed by the graph builder. */
export interface CallGraphIndex {
  byFrom: ReadonlyMap<string, readonly XrefEntry[]>;
  byTarget: ReadonlyMap<string, readonly XrefEntry[]>;
}

interface MutableNode {
  key: string;
  label: string;
  depth: number;
  inProject: boolean;
  callers: number;
  callees: number;
}

function sideInProject(side: 'callers' | 'callees', info: { inProject?: boolean }): boolean {
  return side === 'callers' ? true : info.inProject === true;
}

function addEdge(map: Map<string, CallGraphEdge>, from: string, to: string): void {
  const key = `${from}\u0000${to}`;
  const existing = map.get(key);
  if (existing) existing.count++;
  else map.set(key, { from, to, count: 1 });
}

function directCallers(index: CallGraphIndex, key: string): { entries: XrefEntry[]; countByNode: Map<string, { label: string; count: number; inProject?: boolean }> } {
  const entries = (index.byTarget.get(key) ?? []).filter((x) => x.kind === 'call');
  const countByNode = new Map<string, { label: string; count: number; inProject?: boolean }>();
  for (const x of entries) {
    const cur = countByNode.get(x.fromKey);
    if (cur) cur.count++;
    else countByNode.set(x.fromKey, { label: x.fromLabel, count: 1 });
  }
  return { entries, countByNode };
}

function directCallees(index: CallGraphIndex, key: string): { entries: XrefEntry[]; countByNode: Map<string, { label: string; count: number; inProject: boolean }> } {
  const entries = (index.byFrom.get(key) ?? []).filter((x) => x.kind === 'call');
  const countByNode = new Map<string, { label: string; count: number; inProject: boolean }>();
  for (const x of entries) {
    const cur = countByNode.get(x.targetKey);
    if (cur) cur.count++;
    else countByNode.set(x.targetKey, { label: x.targetLabel, count: 1, inProject: x.targetInProject });
  }
  return { entries, countByNode };
}

/** Builds a compact call graph for `rootKey`. */
export function buildCallGraph(
  index: CallGraphIndex,
  rootKey: string,
  rootLabel: string,
  options: CallGraphOptions = {},
): CallGraph {
  const depthLimit = options.depth === 2 ? 2 : 1;
  const maxNodes = Math.max(1, Math.min(64, options.maxNodes ?? 16));
  const maxTotalNodes = Math.max(2, Math.min(128, options.maxTotalNodes ?? 48));
  const edges = new Map<string, CallGraphEdge>();
  const truncated = { value: false };
  const rootSide = directCallers(index, rootKey);
  const rootOut = directCallees(index, rootKey);
  for (const x of rootSide.entries) addEdge(edges, x.fromKey, rootKey);
  for (const x of rootOut.entries) addEdge(edges, rootKey, x.targetKey);

  const nodes = new Map<string, MutableNode>();
  const toNode = (key: string, label: string, depthNum: number, inProject: boolean): MutableNode => {
    const existing = nodes.get(key);
    if (existing) {
      if (depthNum < existing.depth) existing.depth = depthNum;
      if (inProject) existing.inProject = true;
      if (!existing.label && label) existing.label = label;
      return existing;
    }
    const created: MutableNode = { key, label, depth: depthNum, inProject, callers: 0, callees: 0 };
    nodes.set(key, created);
    return created;
  };

  const collectSide = (side: 'callers' | 'callees'): MutableNode[] => {
    const direct = side === 'callers' ? rootSide.countByNode : rootOut.countByNode;
    const ordered = [...direct.entries()].sort((a, b) => {
      const ai = a[1].count;
      const bi = b[1].count;
      if (ai !== bi) return bi - ai;
      return a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0;
    });
    if (ordered.length > maxNodes) truncated.value = true;
    const out: MutableNode[] = [];
    for (const [key, info] of ordered.slice(0, maxNodes)) {
      if (key === rootKey) continue;
      const label = info.label || key;
      const inProject = sideInProject(side, info);
      out.push(toNode(key, label, 1, inProject));
    }
    if (depthLimit > 1) {
      for (const node of [...out]) {
        if (out.length + nodes.size >= maxTotalNodes) { truncated.value = true; break; }
        const second = side === 'callers' ? directCallers(index, node.key) : directCallees(index, node.key);
        for (const x of second.entries) {
          if (side === 'callers') addEdge(edges, x.fromKey, node.key);
          else addEdge(edges, node.key, x.targetKey);
        }
        const secondOrdered = [...second.countByNode.entries()].sort((a, b) => b[1].count - a[1].count);
        if (secondOrdered.length > maxNodes) truncated.value = true;
        let addedForNode = 0;
        for (const [key, info] of secondOrdered) {
          if (key === rootKey || nodes.has(key)) continue;
          if (out.length + nodes.size >= maxTotalNodes || addedForNode >= maxNodes) {
            truncated.value = true;
            break;
          }
          const label = info.label || key;
          const inProject = sideInProject(side, info);
          out.push(toNode(key, label, 2, inProject));
          addedForNode++;
        }
      }
    }
    return out;
  };

  const callerNodes = collectSide('callers');
  const calleeNodes = collectSide('callees');
  for (const node of nodes.values()) {
    node.callers = directCallers(index, node.key).countByNode.size;
    node.callees = directCallees(index, node.key).countByNode.size;
  }
  const root: CallGraphNode = {
    key: rootKey,
    label: rootLabel,
    depth: 0,
    inProject: true,
    callers: rootSide.countByNode.size,
    callees: rootOut.countByNode.size,
  };
  const sortSide = (list: MutableNode[]): CallGraphNode[] => [...list]
    .sort((a, b) => a.depth - b.depth || Number(b.inProject) - Number(a.inProject) || (a.label < b.label ? -1 : a.label > b.label ? 1 : 0))
    .map((n) => ({ ...n }));

  return {
    root,
    callers: sortSide(callerNodes),
    callees: sortSide(calleeNodes),
    edges: [...edges.values()].sort((a, b) => a.from.localeCompare(b.from) || a.to.localeCompare(b.to)),
    truncated: truncated.value,
  };
}
