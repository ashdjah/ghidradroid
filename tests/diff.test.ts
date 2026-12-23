import { describe, expect, it } from 'vitest';
import {
  diffProjects, type ComparableClass, type ComparableComponent, type ComparableMethod,
  type ComparableProject,
} from '../src/core/diff';

interface FixtureSpec {
  name?: string;
  size?: number;
  formatLabel?: string;
  raw?: boolean;
  packageName?: string;
  versionName?: string;
  versionCode?: number;
  minSdk?: number;
  targetSdk?: number;
  debuggable?: boolean;
  permissions?: string[];
  components?: ComparableComponent[];
  classes?: Record<string, string[]>;
  strings?: string[];
  nativeLibs?: string[];
}

function makeProject(spec: FixtureSpec): ComparableProject {
  const classes: ComparableClass[] = Object.entries(spec.classes ?? {}).map(([name, labels]) => ({
    cls: { name },
    methods: labels.map((label) => ({ key: `${name}->${label}`, label })),
  }));
  const methods = new Map<string, ComparableMethod>();
  for (const group of classes) {
    for (const method of group.methods) {
      const key = `${group.cls.name}->${method.label}`;
      methods.set(key, { key, label: method.label, className: group.cls.name });
    }
  }
  const base = {
    name: spec.name ?? 'a.apk',
    size: spec.size ?? 100,
    formatLabel: spec.formatLabel ?? 'Android APK',
    classes,
    methods,
    strings: (spec.strings ?? []).map((text) => ({ text })),
  };
  if (spec.raw) return base;
  return {
    ...base,
    manifest: {
      ...(spec.packageName !== undefined ? { packageName: spec.packageName } : {}),
      ...(spec.versionName !== undefined ? { versionName: spec.versionName } : {}),
      ...(spec.versionCode !== undefined ? { versionCode: spec.versionCode } : {}),
      ...(spec.minSdk !== undefined ? { minSdk: spec.minSdk } : {}),
      ...(spec.targetSdk !== undefined ? { targetSdk: spec.targetSdk } : {}),
      ...(spec.debuggable !== undefined ? { debuggable: spec.debuggable } : {}),
      permissions: spec.permissions ?? [],
      components: spec.components ?? [],
    },
    apk: { nativeLibs: (spec.nativeLibs ?? []).map((path) => ({ path })) },
  };
}

describe('diffProjects', () => {
  it('reports no changes for identical projects', () => {
    const spec: FixtureSpec = {
      packageName: 'com.smaliatlas.demo', versionName: '1.0', versionCode: 1, minSdk: 26, targetSdk: 35,
      debuggable: false, permissions: ['android.permission.INTERNET'],
      components: [{ kind: 'activity', name: 'com.smaliatlas.demo.MainActivity', exported: true }],
      classes: { 'com.smaliatlas.demo.MainActivity': ['onCreate()', 'onClick()'] },
      strings: ['hello', 'world'], nativeLibs: ['lib/arm64-v8a/libdemo.so'],
    };
    const diff = diffProjects(makeProject(spec), makeProject({ ...spec, name: 'b.apk' }));
    expect(diff.totalChanges).toBe(0);
    expect(diff.metadata).toEqual([]);
    expect(diff.permissions).toEqual({ added: [], removed: [] });
    expect(diff.components.added.total).toBe(0);
    expect(diff.components.removed.total).toBe(0);
    expect(diff.classes.added.total).toBe(0);
    expect(diff.classes.removed.total).toBe(0);
    expect(diff.classes.changed.total).toBe(0);
    expect(diff.methods.added.total).toBe(0);
    expect(diff.methods.removed.total).toBe(0);
    expect(diff.strings.added.total).toBe(0);
    expect(diff.strings.removed.total).toBe(0);
    expect(diff.nativeLibs.added.total).toBe(0);
    expect(diff.nativeLibs.removed.total).toBe(0);
    expect(diff.a).toEqual({ name: 'a.apk', size: 100, formatLabel: 'Android APK' });
    expect(diff.b.name).toBe('b.apk');
  });

  it('detects raw size changes even when the formatted sizes round the same', () => {
    const a = makeProject({ name: 'a.bin', formatLabel: 'Raw data', raw: true, size: 10_000_000 });
    const b = makeProject({ name: 'b.bin', formatLabel: 'Raw data', raw: true, size: 10_000_500 });
    expect(diffProjects(a, b).metadata).toEqual([{ field: 'size', a: '9.54 MB', b: '9.54 MB' }]);
  });

  it('reports metadata changes only for fields that differ, in a fixed order', () => {
    const a = makeProject({
      name: 'old.apk', size: 100, formatLabel: 'Android APK', packageName: 'com.old', versionName: '1.0',
      versionCode: 1, minSdk: 24, targetSdk: 34, debuggable: false,
    });
    const b = makeProject({
      name: 'new.apk', size: 2048, formatLabel: 'Split APK', packageName: 'com.new', versionName: '2.0',
      versionCode: 2, minSdk: 26, targetSdk: 35, debuggable: true,
    });
    const diff = diffProjects(a, b);
    expect(diff.metadata).toEqual([
      { field: 'package', a: 'com.old', b: 'com.new' },
      { field: 'versionName', a: '1.0', b: '2.0' },
      { field: 'versionCode', a: '1', b: '2' },
      { field: 'minSdk', a: '24', b: '26' },
      { field: 'targetSdk', a: '34', b: '35' },
      { field: 'debuggable', a: 'false', b: 'true' },
      { field: 'format', a: 'Android APK', b: 'Split APK' },
      { field: 'size', a: '100 B', b: '2.0 KB' },
    ]);
    expect(diff.totalChanges).toBe(0);

    const partial = diffProjects(
      makeProject({ packageName: 'com.same', versionName: '1.0', minSdk: 26, debuggable: false }),
      makeProject({ packageName: 'com.same', versionName: '1.0', minSdk: 26, targetSdk: 35, debuggable: false }),
    );
    expect(partial.metadata).toEqual([{ field: 'targetSdk', a: '—', b: '35' }]);
    expect(partial.totalChanges).toBe(0);
  });

  it('diffs permissions as sorted unique added and removed sets', () => {
    const a = makeProject({ permissions: ['B', 'A', 'C', 'A'] });
    const b = makeProject({ permissions: ['E', 'C', 'B', 'D', 'D'] });
    const diff = diffProjects(a, b);
    expect(diff.permissions.added).toEqual(['D', 'E']);
    expect(diff.permissions.removed).toEqual(['A']);
    expect(diff.totalChanges).toBe(3);
  });

  it('diffs components by kind and name', () => {
    const a = makeProject({
      components: [
        { kind: 'activity', name: 'com.example.Main', exported: true },
        { kind: 'service', name: 'com.example.Sync', exported: false },
        { kind: 'receiver', name: 'com.example.Same', exported: null },
      ],
    });
    const b = makeProject({
      components: [
        { kind: 'activity', name: 'com.example.Main', exported: true },
        { kind: 'provider', name: 'com.example.Same', exported: false },
        { kind: 'receiver', name: 'com.example.New', exported: false },
      ],
    });
    const diff = diffProjects(a, b);
    expect(diff.components.added.total).toBe(2);
    expect(diff.components.added.items).toEqual([
      { name: 'com.example.Same', kind: 'provider', exported: false },
      { name: 'com.example.New', kind: 'receiver', exported: false },
    ]);
    expect(diff.components.removed.total).toBe(2);
    expect(diff.components.removed.items).toEqual([
      { name: 'com.example.Same', kind: 'receiver', exported: null },
      { name: 'com.example.Sync', kind: 'service', exported: false },
    ]);
    expect(diff.totalChanges).toBe(4);
  });

  it('diffs classes, changed class methods and global methods', () => {
    const a = makeProject({
      classes: {
        'com.example.A': ['m1()', 'm2()', 'm0()'],
        'com.example.B': ['m3()'],
        'com.example.Gone': ['mx()'],
      },
    });
    const b = makeProject({
      classes: {
        'com.example.A': ['m1()', 'm2()', 'm4()'],
        'com.example.B': ['m3()'],
        'com.example.New': ['m5()'],
      },
    });
    const diff = diffProjects(a, b);
    expect(diff.classes.added.total).toBe(1);
    expect(diff.classes.added.items).toEqual(['com.example.New']);
    expect(diff.classes.removed.total).toBe(1);
    expect(diff.classes.removed.items).toEqual(['com.example.Gone']);
    expect(diff.classes.changed.total).toBe(1);
    expect(diff.classes.changed.truncated).toBe(false);
    expect(diff.classes.changed.items).toEqual([{
      name: 'com.example.A',
      addedMethods: { total: 1, items: ['m4()'], truncated: false },
      removedMethods: { total: 1, items: ['m0()'], truncated: false },
    }]);

    expect(diff.methods.added.items.map((m) => `${m.className}.${m.label}`)).toEqual([
      'com.example.A.m4()',
      'com.example.New.m5()',
    ]);
    expect(diff.methods.removed.items.map((m) => `${m.className}.${m.label}`)).toEqual([
      'com.example.A.m0()',
      'com.example.Gone.mx()',
    ]);
    expect(diff.methods.added.items[0]).toMatchObject({ key: 'com.example.A->m4()', label: 'm4()', className: 'com.example.A' });
    // classes added 1 + removed 1 + changed 1 + methods added 2 + removed 2
    expect(diff.totalChanges).toBe(7);
  });

  it('caps changed class method lists while keeping the real totals', () => {
    const a = makeProject({ classes: { A: ['keep()', 'r1()', 'r2()'] } });
    const b = makeProject({ classes: { A: ['keep()', 'a1()', 'a2()', 'a3()'] } });
    const diff = diffProjects(a, b, { maxChangedClassMethods: 1 });
    const changed = diff.classes.changed.items[0];
    expect(changed.addedMethods.total).toBe(3);
    expect(changed.addedMethods.items).toEqual(['a1()']);
    expect(changed.addedMethods.truncated).toBe(true);
    expect(changed.removedMethods.total).toBe(2);
    expect(changed.removedMethods.items).toEqual(['r1()']);
    expect(changed.removedMethods.truncated).toBe(true);
    // The class counts as one change; methods are counted in the methods section (3 + 2).
    expect(diff.totalChanges).toBe(1 + 3 + 2);
  });

  it('caps string lists with the real totals and supports a zero cap', () => {
    const a = makeProject({ strings: ['keep', 'old1', 'old2', 'old3'] });
    const b = makeProject({ strings: ['keep', 'new3', 'new1', 'new2', 'new1'] });
    const diff = diffProjects(a, b, { maxStrings: 2 });
    expect(diff.strings.added).toEqual({ total: 3, items: ['new1', 'new2'], truncated: true });
    expect(diff.strings.removed).toEqual({ total: 3, items: ['old1', 'old2'], truncated: true });
    expect(diff.totalChanges).toBe(6);

    const zero = diffProjects(a, b, { maxStrings: 0 });
    expect(zero.strings.added).toEqual({ total: 3, items: [], truncated: true });
    expect(zero.strings.removed).toEqual({ total: 3, items: [], truncated: true });
    expect(zero.totalChanges).toBe(6);
  });

  it('diffs native libraries with a cap', () => {
    const a = makeProject({ nativeLibs: ['lib/armeabi-v7a/liba.so', 'lib/arm64-v8a/liba.so', 'lib/x86/libold.so'] });
    const b = makeProject({ nativeLibs: ['lib/arm64-v8a/liba.so', 'lib/arm64-v8a/libnew.so', 'lib/armeabi-v7a/libb.so'] });
    const diff = diffProjects(a, b, { maxNativeLibs: 1 });
    expect(diff.nativeLibs.added.total).toBe(2);
    expect(diff.nativeLibs.added.items).toEqual(['lib/arm64-v8a/libnew.so']);
    expect(diff.nativeLibs.added.truncated).toBe(true);
    expect(diff.nativeLibs.removed.total).toBe(2);
    expect(diff.nativeLibs.removed.items).toEqual(['lib/armeabi-v7a/liba.so']);
    expect(diff.nativeLibs.removed.truncated).toBe(true);
    expect(diff.totalChanges).toBe(4);
  });

  it('handles projects without manifest, apk metadata, classes or strings', () => {
    const rawA = makeProject({ name: 'a.bin', formatLabel: 'Raw data', raw: true, size: 10 });
    const rawB = makeProject({ name: 'b.bin', formatLabel: 'Raw data', raw: true, size: 10 });
    const same = diffProjects(rawA, rawB);
    expect(same.totalChanges).toBe(0);
    expect(same.metadata).toEqual([]);
    expect(same.permissions).toEqual({ added: [], removed: [] });
    expect(same.components.added.total).toBe(0);
    expect(same.strings.added.total).toBe(0);
    expect(same.nativeLibs.added.total).toBe(0);

    const apk = makeProject({
      formatLabel: 'Android APK', packageName: 'com.example', versionName: '1.0', versionCode: 1,
      minSdk: 24, targetSdk: 35, debuggable: false,
    });
    const mixed = diffProjects(rawA, apk);
    expect(mixed.permissions.added).toEqual([]);
    expect(mixed.metadata.map((m) => m.field)).toEqual(['package', 'versionName', 'versionCode', 'minSdk', 'targetSdk', 'debuggable', 'format', 'size']);
    expect(mixed.metadata[0]).toEqual({ field: 'package', a: '—', b: 'com.example' });
  });

  it('is deterministic regardless of input order', () => {
    const make = (reverse: boolean) => {
      const order = (items: string[]) => (reverse ? [...items].reverse() : items);
      return makeProject({
        classes: {},
        permissions: order(['p.c', 'p.a', 'p.b']),
        strings: order(['s3', 's1', 's2']),
        nativeLibs: order(['lib/z.so', 'lib/a.so']),
      });
    };
    const one = diffProjects(make(false), makeProject({ permissions: ['p.d'], strings: ['s0'], nativeLibs: ['lib/m.so'] }));
    const two = diffProjects(make(true), makeProject({ permissions: ['p.d'], strings: ['s0'], nativeLibs: ['lib/m.so'] }));
    expect(one).toEqual(two);
    expect(one.permissions.removed).toEqual(['p.a', 'p.b', 'p.c']);
    expect(one.strings.removed.items).toEqual(['s1', 's2', 's3']);
    expect(one.nativeLibs.removed.items).toEqual(['lib/a.so', 'lib/z.so']);
  });
});
