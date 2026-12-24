import { describe, expect, it } from 'vitest';
import { buildCallGraph, type CallGraphIndex } from '../src/core/call-graph';
import type { XrefEntry } from '../src/core/analyze';

function xref(fromKey: string, fromLabel: string, targetKey: string, targetLabel: string, inProject = true): XrefEntry {
  return { fromKey, fromLabel, addr: 0, kind: 'call', targetKey, targetLabel, targetInProject: inProject };
}

function makeIndex(entries: XrefEntry[]): CallGraphIndex {
  const byFrom = new Map<string, XrefEntry[]>();
  const byTarget = new Map<string, XrefEntry[]>();
  for (const e of entries) {
    byFrom.set(e.fromKey, [...(byFrom.get(e.fromKey) ?? []), e]);
    byTarget.set(e.targetKey, [...(byTarget.get(e.targetKey) ?? []), e]);
  }
  return { byFrom, byTarget };
}

describe('call graph builder', () => {
  it('returns empty sides for an isolated root', () => {
    const graph = buildCallGraph(makeIndex([]), 'root', 'Root.run');
    expect(graph.root.key).toBe('root');
    expect(graph.callers).toEqual([]);
    expect(graph.callees).toEqual([]);
    expect(graph.edges).toEqual([]);
    expect(graph.truncated).toBe(false);
  });

  it('collects direct callers and callees with aggregated edge counts', () => {
    const index = makeIndex([
      xref('callerA', 'CallerA.go', 'root', 'Root.run'),
      xref('callerA', 'CallerA.go', 'root', 'Root.run'),
      xref('callerB', 'CallerB.go', 'root', 'Root.run'),
      xref('root', 'Root.run', 'calleeX', 'Api.x'),
      xref('root', 'Root.run', 'calleeExt', 'URL.openConnection', false),
    ]);
    const graph = buildCallGraph(index, 'root', 'Root.run');
    expect(graph.root.callers).toBe(2);
    expect(graph.root.callees).toBe(2);
    expect(graph.callers.map((n) => n.key)).toEqual(['callerA', 'callerB']);
    expect(graph.callees.map((n) => n.key)).toEqual(['calleeX', 'calleeExt']);
    expect(graph.callees.find((n) => n.key === 'calleeExt')?.inProject).toBe(false);
    expect(graph.edges.find((e) => e.from === 'callerA' && e.to === 'root')?.count).toBe(2);
  });

  it('walks two layers when depth is 2', () => {
    const index = makeIndex([
      xref('grandCaller', 'Grand.go', 'callerA', 'CallerA.go'),
      xref('callerA', 'CallerA.go', 'root', 'Root.run'),
      xref('root', 'Root.run', 'calleeX', 'Api.x'),
      xref('calleeX', 'Api.x', 'grandCallee', 'Api.y'),
    ]);
    const graph = buildCallGraph(index, 'root', 'Root.run', { depth: 2 });
    expect(graph.callers.find((n) => n.key === 'grandCaller')?.depth).toBe(2);
    expect(graph.callees.find((n) => n.key === 'grandCallee')?.depth).toBe(2);
    expect(graph.edges.some((e) => e.from === 'grandCaller' && e.to === 'callerA')).toBe(true);
    expect(graph.edges.some((e) => e.from === 'calleeX' && e.to === 'grandCallee')).toBe(true);
  });

  it('caps nodes and flags truncation', () => {
    const entries: XrefEntry[] = [];
    for (let i = 0; i < 10; i++) entries.push(xref('root', 'Root.run', `c${i}`, `Callee${i}.x`));
    const graph = buildCallGraph(makeIndex(entries), 'root', 'Root.run', { maxNodes: 3 });
    expect(graph.callees).toHaveLength(3);
    expect(graph.truncated).toBe(true);
  });
});
