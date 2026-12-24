import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import { unzipSync } from 'fflate';
import { getMethodCode, parseDex, type DexFile, type DexMethod } from '../src/core/dex';
import {
  diffProjects, type ComparableMethod, type ComparableProject,
} from '../src/core/diff';

const zip = unzipSync(new Uint8Array(fs.readFileSync('samples/demo.apk')));
const dex = parseDex(zip['classes.dex']);

const NAMES = ['factorial', 'checksum'];

function classNameOf(method: DexMethod): string {
  return method.classType.slice(1, -1).replace(/\//g, '.').replace(/\$/g, '.');
}

function projectFrom(name: string, source: DexFile, methodNames: readonly string[]): ComparableProject {
  const methods = new Map<string, ComparableMethod>();
  for (const methodName of methodNames) {
    const method = source.methods.find((m) => m.name === methodName);
    if (!method) throw new Error(`missing demo method ${methodName}`);
    getMethodCode(source, method);
    methods.set(method.ref, {
      key: method.ref,
      label: method.label,
      className: classNameOf(method),
      method,
      dexIndex: 0,
    });
  }
  return {
    name,
    size: 100,
    formatLabel: 'DEX',
    classes: [],
    methods,
    strings: [],
    dexes: [source],
  };
}

/** Clones the DEX, changing the first `const/4` literal in one method. */
function cloneWithLiteralChange(source: DexFile, methodName: string): DexFile {
  const original = source.methods.find((m) => m.name === methodName);
  if (!original) throw new Error(`missing demo method ${methodName}`);
  const code = getMethodCode(source, original);
  if (!code) throw new Error(`demo method ${methodName} has no code`);
  let changed = false;
  const insns = code.insns.map((insn) => {
    if (changed || insn.mnemonic !== 'const/4') return insn;
    changed = true;
    const literal = ((Number(insn.literal ?? 0) + 1) & 0xf);
    return { ...insn, literal };
  });
  if (!changed) throw new Error(`demo method ${methodName} has no const/4`);
  const nextMethod: DexMethod = {
    ...original,
    code: { ...code, insns },
    codeLoaded: true,
  };
  return {
    ...source,
    methods: source.methods.map((m) => (m === original ? nextMethod : m)),
  };
}

describe('diffProjects method body comparison', () => {
  it('reports no body change for identical bytecode', () => {
    const a = projectFrom('a.dex', dex, NAMES);
    const b = projectFrom('b.dex', dex, NAMES);
    const diff = diffProjects(a, b);
    expect(diff.bodyChanges).toEqual({ total: 0, items: [], truncated: false });
    expect(diff.totalChanges).toBe(0);
  });

  it('reports a changed shared method body with instruction and line counts', () => {
    const changedDex = cloneWithLiteralChange(dex, 'factorial');
    const diff = diffProjects(projectFrom('a.dex', dex, NAMES), projectFrom('b.dex', changedDex, NAMES));
    expect(diff.methods.added.total).toBe(0);
    expect(diff.methods.removed.total).toBe(0);
    expect(diff.bodyChanges.total).toBe(1);
    expect(diff.bodyChanges.truncated).toBe(false);
    const [change] = diff.bodyChanges.items;
    expect(change).toMatchObject({
      label: dex.methods.find((m) => m.name === 'factorial')!.label,
      className: 'com.smaliatlas.demo.Vault',
      beforeInstructions: change.afterInstructions,
      addedLines: 1,
      removedLines: 1,
      diffTruncated: false,
    });
    expect(change.diff.some((line) => line.kind === 'removed' && line.text.includes('const/4'))).toBe(true);
    expect(change.diff.some((line) => line.kind === 'added' && line.text.includes('const/4'))).toBe(true);
    expect(change.diff.some((line) => line.kind === 'same')).toBe(true);
    expect(diff.totalChanges).toBe(1);
  });

  it('caps body changes and diff lines deterministically', () => {
    const a = projectFrom('a.dex', dex, NAMES);
    const b = projectFrom('b.dex', cloneWithLiteralChange(cloneWithLiteralChange(dex, 'checksum'), 'factorial'), NAMES);
    const full = diffProjects(a, b);
    expect(full.bodyChanges.total).toBe(2);
    expect(full.bodyChanges.items.map((item) => item.label)).toEqual(
      [...full.bodyChanges.items.map((item) => item.label)].sort((x, y) => (x < y ? -1 : x > y ? 1 : 0)),
    );
    expect(full.bodyChanges.items[0].label).toContain('checksum');

    const capped = diffProjects(a, b, { maxBodyChanges: 1, maxBodyDiffLines: 1 });
    expect(capped.bodyChanges.total).toBe(2);
    expect(capped.bodyChanges.items).toHaveLength(1);
    expect(capped.bodyChanges.truncated).toBe(true);
    expect(capped.bodyChanges.items[0].diff).toHaveLength(1);
    expect(capped.bodyChanges.items[0].diffTruncated).toBe(true);
    expect(capped.bodyChanges.items[0].totalDiffLines).toBeGreaterThan(1);
    expect(capped.totalChanges).toBe(2);

    const zero = diffProjects(a, b, { maxBodyChanges: 0 });
    expect(zero.bodyChanges.total).toBe(2);
    expect(zero.bodyChanges.items).toEqual([]);
    expect(zero.bodyChanges.truncated).toBe(true);
    expect(zero.totalChanges).toBe(2);
  });

  it('skips methods without body metadata (synthetic projects)', () => {
    const methodKey = dex.methods.find((m) => m.name === 'factorial')!.ref;
    const make = (name: string): ComparableProject => ({
      name,
      size: 1,
      formatLabel: 'Android APK',
      classes: [],
      methods: new Map([[methodKey, { key: methodKey, label: 'factorial(int)', className: 'com.example.Vault' }]]),
      strings: [],
    });
    const diff = diffProjects(make('a.apk'), make('b.apk'));
    expect(diff.bodyChanges).toEqual({ total: 0, items: [], truncated: false });
    expect(diff.totalChanges).toBe(0);
  });
});
