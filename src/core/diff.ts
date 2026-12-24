/**
 * Pure comparison of two analyzed projects.
 * Compares manifest metadata, permissions, components, classes (including
 * per-class method changes), methods, strings and native libraries. All lists
 * are deterministic (sorted) and capped so large APKs stay usable.
 */

import type { ManifestComponent } from './axml';
import { formatSmali } from './dalvik';
import { dexResolver, getMethodCode, type DexCode, type DexFile, type DexMethod } from './dex';

export type DiffMetaField =
  | 'package' | 'versionName' | 'versionCode' | 'minSdk' | 'targetSdk'
  | 'debuggable' | 'format' | 'size';

export interface ComparableComponent {
  kind: ManifestComponent['kind'] | string;
  name: string;
  exported?: boolean | null;
}

export interface ComparableManifest {
  packageName?: string;
  versionName?: string;
  versionCode?: number;
  minSdk?: number;
  targetSdk?: number;
  debuggable?: boolean;
  permissions?: readonly string[];
  components?: readonly ComparableComponent[];
}

export interface ComparableMethod {
  key: string;
  label: string;
  className: string;
  /** Optional DexMethod for body comparison; real Project MethodInfo carries both. */
  method?: DexMethod;
  dexIndex?: number;
}

export interface ComparableClass {
  cls: { name: string };
  methods: readonly { key?: string; label: string }[];
}

/** Minimal structural view of an analyzed project; `Project` satisfies it. */
export interface ComparableProject {
  name: string;
  size: number;
  formatLabel: string;
  manifest?: ComparableManifest;
  apk?: { nativeLibs: readonly { path: string }[] };
  classes: readonly ComparableClass[];
  methods: ReadonlyMap<string, ComparableMethod>;
  strings: readonly { text: string }[];
  /** Optional DEX files used to compare shared method bodies; real Project carries them. */
  dexes?: readonly DexFile[];
}

export interface DiffTruncatedList<T> {
  /** Total number of differing items before the cap. */
  total: number;
  items: T[];
  truncated: boolean;
}

export interface ComponentDiffItem {
  name: string;
  kind: string;
  exported?: boolean | null;
}

export interface MethodDiffItem {
  key: string;
  label: string;
  className: string;
}

export interface ChangedClass {
  name: string;
  addedMethods: DiffTruncatedList<string>;
  removedMethods: DiffTruncatedList<string>;
}

export interface MetadataChange {
  field: DiffMetaField;
  a: string;
  b: string;
}

export interface DiffSide {
  name: string;
  size: number;
  formatLabel: string;
}

export interface MethodBodyLine {
  kind: 'same' | 'added' | 'removed';
  text: string;
}

export interface MethodBodyChange {
  key: string;
  label: string;
  className: string;
  beforeInstructions: number;
  afterInstructions: number;
  addedLines: number;
  removedLines: number;
  diff: MethodBodyLine[];
  diffTruncated: boolean;
  totalDiffLines: number;
}

export interface ProjectDiff {
  a: DiffSide;
  b: DiffSide;
  metadata: MetadataChange[];
  permissions: { added: string[]; removed: string[] };
  components: { added: DiffTruncatedList<ComponentDiffItem>; removed: DiffTruncatedList<ComponentDiffItem> };
  classes: {
    added: DiffTruncatedList<string>;
    removed: DiffTruncatedList<string>;
    changed: DiffTruncatedList<ChangedClass>;
  };
  methods: { added: DiffTruncatedList<MethodDiffItem>; removed: DiffTruncatedList<MethodDiffItem> };
  /** Shared methods whose bytecode body differs (capped). */
  bodyChanges: DiffTruncatedList<MethodBodyChange>;
  strings: { added: DiffTruncatedList<string>; removed: DiffTruncatedList<string> };
  nativeLibs: { added: DiffTruncatedList<string>; removed: DiffTruncatedList<string> };
  /** Sum of added/removed/changed totals across all sections (metadata excluded). */
  totalChanges: number;
}

export interface DiffOptions {
  maxStrings?: number;
  maxMethods?: number;
  maxClasses?: number;
  maxComponents?: number;
  maxNativeLibs?: number;
  maxChangedClassMethods?: number;
  maxBodyChanges?: number;
  maxBodyDiffLines?: number;
}

const DEFAULT_OPTIONS: Required<DiffOptions> = {
  maxStrings: 1000,
  maxMethods: 1000,
  maxClasses: 500,
  maxComponents: 500,
  maxNativeLibs: 500,
  maxChangedClassMethods: 50,
  maxBodyChanges: 100,
  maxBodyDiffLines: 60,
};

function limitOf(value: number | undefined, fallback: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) return fallback;
  return Math.max(0, Math.floor(value));
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function truncated<T>(all: T[], limit: number): DiffTruncatedList<T> {
  return {
    total: all.length,
    items: all.slice(0, limit),
    truncated: all.length > limit,
  };
}

function diffKeyed<T>(
  a: ReadonlyMap<string, T>,
  b: ReadonlyMap<string, T>,
  limit: number,
  compare: (x: T, y: T) => number,
): { added: DiffTruncatedList<T>; removed: DiffTruncatedList<T> } {
  const addedAll: T[] = [];
  for (const [key, value] of b) if (!a.has(key)) addedAll.push(value);
  const removedAll: T[] = [];
  for (const [key, value] of a) if (!b.has(key)) removedAll.push(value);
  addedAll.sort(compare);
  removedAll.sort(compare);
  return { added: truncated(addedAll, limit), removed: truncated(removedAll, limit) };
}

interface ClassMethods {
  labels: string[];
  set: Set<string>;
}

function classMethodMap(project: ComparableProject): Map<string, ClassMethods> {
  const map = new Map<string, Set<string>>();
  for (const group of project.classes) {
    let set = map.get(group.cls.name);
    if (!set) {
      set = new Set<string>();
      map.set(group.cls.name, set);
    }
    for (const method of group.methods) set.add(method.label);
  }
  const out = new Map<string, ClassMethods>();
  for (const [name, set] of map) {
    out.set(name, { labels: [...set].sort(cmp), set });
  }
  return out;
}

function formatSize(n: number): string {
  if (!Number.isFinite(n)) return '—';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function display(value: string | number | boolean | undefined): string {
  if (value === undefined || value === '') return '—';
  return String(value);
}

interface BodySnapshot {
  lines: string[];
  instructions: number;
  canonical: string;
}

/**
 * Builds normalized body lines for a DEX method: formatted Smali instructions in
 * order plus try/catch ranges. Debug `.line` directives and comments are left
 * out so recompiling with different line numbers does not look like a change.
 */
function methodBodySnapshot(dex: DexFile, method: DexMethod): BodySnapshot | null {
  let code: DexCode | undefined;
  try {
    code = getMethodCode(dex, method);
  } catch {
    // Malformed code item: skip body comparison for this method.
    return null;
  }
  if (!code || code.insns.length === 0) return null;
  const res = dexResolver(dex);
  const lines: string[] = [];
  let instructions = 0;
  for (const insn of code.insns) {
    if (insn.isPayload) continue;
    lines.push(formatSmali(insn, res));
    instructions += 1;
  }
  if (instructions === 0) return null;
  for (const t of code.tries) {
    const handlers = t.handlers.map((h) => `0x${h.addr.toString(16)}:${h.type ?? 'any'}`).join(',');
    lines.push(`.try 0x${t.start.toString(16)}..0x${t.end.toString(16)} -> ${handlers}`);
  }
  return { lines, instructions, canonical: lines.join('\n') };
}

const BODY_CONTEXT = 2;
const MAX_LCS_LINES = 400;

type LineOps = { ops: MethodBodyLine[]; complete: boolean };

/** Line-level LCS diff with bounded memory; falls back to block replace for huge bodies. */
function diffBodyLines(a: string[], b: string[]): LineOps {
  let prefix = 0;
  while (prefix < a.length && prefix < b.length && a[prefix] === b[prefix]) prefix += 1;
  let suffix = 0;
  while (suffix < a.length - prefix && suffix < b.length - prefix
    && a[a.length - 1 - suffix] === b[b.length - 1 - suffix]) suffix += 1;
  const midA = a.slice(prefix, a.length - suffix);
  const midB = b.slice(prefix, b.length - suffix);
  const ops: MethodBodyLine[] = [];
  for (let i = 0; i < prefix; i++) ops.push({ kind: 'same', text: a[i] });
  let complete = true;
  if (midA.length === 0 || midB.length === 0) {
    for (const line of midA) ops.push({ kind: 'removed', text: line });
    for (const line of midB) ops.push({ kind: 'added', text: line });
  } else if (midA.length > MAX_LCS_LINES || midB.length > MAX_LCS_LINES) {
    complete = false;
    for (const line of midA) ops.push({ kind: 'removed', text: line });
    for (const line of midB) ops.push({ kind: 'added', text: line });
  } else {
    const n = midA.length;
    const m = midB.length;
    const width = m + 1;
    const dp = new Uint32Array((n + 1) * width);
    for (let i = n - 1; i >= 0; i--) {
      for (let j = m - 1; j >= 0; j--) {
        if (midA[i] === midB[j]) dp[i * width + j] = dp[(i + 1) * width + j + 1] + 1;
        else dp[i * width + j] = Math.max(dp[(i + 1) * width + j], dp[i * width + j + 1]);
      }
    }
    let i = 0;
    let j = 0;
    while (i < n && j < m) {
      if (midA[i] === midB[j]) {
        ops.push({ kind: 'same', text: midA[i] });
        i += 1;
        j += 1;
      } else if (dp[(i + 1) * width + j] >= dp[i * width + j + 1]) {
        ops.push({ kind: 'removed', text: midA[i] });
        i += 1;
      } else {
        ops.push({ kind: 'added', text: midB[j] });
        j += 1;
      }
    }
    while (i < n) { ops.push({ kind: 'removed', text: midA[i] }); i += 1; }
    while (j < m) { ops.push({ kind: 'added', text: midB[j] }); j += 1; }
  }
  for (let i = a.length - suffix; i < a.length; i++) ops.push({ kind: 'same', text: a[i] });
  return { ops, complete };
}

/** Keeps only changed lines with a little surrounding context. */
function hunkBodyDiff(ops: MethodBodyLine[]): MethodBodyLine[] {
  const keep = new Set<number>();
  for (let i = 0; i < ops.length; i++) {
    if (ops[i].kind === 'same') continue;
    for (let k = Math.max(0, i - BODY_CONTEXT); k <= Math.min(ops.length - 1, i + BODY_CONTEXT); k++) keep.add(k);
  }
  const out: MethodBodyLine[] = [];
  for (let i = 0; i < ops.length; i++) {
    if (keep.has(i)) out.push(ops[i]);
  }
  return out;
}

function collectBodyChanges(
  a: ComparableProject,
  b: ComparableProject,
  maxChanges: number,
  maxDiffLines: number,
): DiffTruncatedList<MethodBodyChange> {
  const items: MethodBodyChange[] = [];
  let total = 0;
  const sharedKeys = [...a.methods.keys()].filter((key) => b.methods.has(key)).sort(cmp);
  for (const key of sharedKeys) {
    const ma = a.methods.get(key);
    const mb = b.methods.get(key);
    if (!ma?.method || !mb?.method) continue;
    const dexA = a.dexes?.[ma.dexIndex ?? 0];
    const dexB = b.dexes?.[mb.dexIndex ?? 0];
    if (!dexA || !dexB) continue;
    const snapA = methodBodySnapshot(dexA, ma.method);
    const snapB = methodBodySnapshot(dexB, mb.method);
    if (!snapA || !snapB || snapA.canonical === snapB.canonical) continue;
    total += 1;
    if (items.length >= maxChanges) continue;
    const { ops, complete } = diffBodyLines(snapA.lines, snapB.lines);
    const hunks = hunkBodyDiff(ops);
    const addedLines = ops.filter((line) => line.kind === 'added').length;
    const removedLines = ops.filter((line) => line.kind === 'removed').length;
    const diff = hunks.slice(0, maxDiffLines);
    items.push({
      key,
      label: ma.label,
      className: ma.className,
      beforeInstructions: snapA.instructions,
      afterInstructions: snapB.instructions,
      addedLines,
      removedLines,
      diff,
      diffTruncated: !complete || hunks.length > diff.length,
      totalDiffLines: hunks.length,
    });
  }
  items.sort((x, y) => cmp(x.className, y.className) || cmp(x.label, y.label) || cmp(x.key, y.key));
  return { total, items, truncated: total > items.length };
}

function metadataChanges(a: ComparableProject, b: ComparableProject): MetadataChange[] {
  const am = a.manifest;
  const bm = b.manifest;
  const rows: { field: DiffMetaField; a: string; b: string }[] = [
    { field: 'package', a: display(am?.packageName), b: display(bm?.packageName) },
    { field: 'versionName', a: display(am?.versionName), b: display(bm?.versionName) },
    { field: 'versionCode', a: display(am?.versionCode), b: display(bm?.versionCode) },
    { field: 'minSdk', a: display(am?.minSdk), b: display(bm?.minSdk) },
    { field: 'targetSdk', a: display(am?.targetSdk), b: display(bm?.targetSdk) },
    { field: 'debuggable', a: display(am?.debuggable), b: display(bm?.debuggable) },
    { field: 'format', a: a.formatLabel, b: b.formatLabel },
  ];
  const changes = rows.filter((row) => row.a !== row.b);
  // Compare the raw byte counts so sub-display-unit size changes are not hidden by rounding.
  if (a.size !== b.size) changes.push({ field: 'size', a: formatSize(a.size), b: formatSize(b.size) });
  return changes;
}

export function diffProjects(
  a: ComparableProject,
  b: ComparableProject,
  options: DiffOptions = {},
): ProjectDiff {
  const limits: Required<DiffOptions> = {
    maxStrings: limitOf(options.maxStrings, DEFAULT_OPTIONS.maxStrings),
    maxMethods: limitOf(options.maxMethods, DEFAULT_OPTIONS.maxMethods),
    maxClasses: limitOf(options.maxClasses, DEFAULT_OPTIONS.maxClasses),
    maxComponents: limitOf(options.maxComponents, DEFAULT_OPTIONS.maxComponents),
    maxNativeLibs: limitOf(options.maxNativeLibs, DEFAULT_OPTIONS.maxNativeLibs),
    maxChangedClassMethods: limitOf(options.maxChangedClassMethods, DEFAULT_OPTIONS.maxChangedClassMethods),
    maxBodyChanges: limitOf(options.maxBodyChanges, DEFAULT_OPTIONS.maxBodyChanges),
    maxBodyDiffLines: limitOf(options.maxBodyDiffLines, DEFAULT_OPTIONS.maxBodyDiffLines),
  };

  // Permissions and components from the manifest.
  const aPerms = new Set(a.manifest?.permissions ?? []);
  const bPerms = new Set(b.manifest?.permissions ?? []);
  const permissions = {
    added: [...bPerms].filter((p) => !aPerms.has(p)).sort(cmp),
    removed: [...aPerms].filter((p) => !bPerms.has(p)).sort(cmp),
  };

  const componentMap = (project: ComparableProject): Map<string, ComponentDiffItem> => {
    const map = new Map<string, ComponentDiffItem>();
    for (const comp of project.manifest?.components ?? []) {
      const key = `${comp.kind}\u0000${comp.name}`;
      if (!map.has(key)) map.set(key, { name: comp.name, kind: comp.kind, exported: comp.exported ?? null });
    }
    return map;
  };
  const components = diffKeyed(
    componentMap(a),
    componentMap(b),
    limits.maxComponents,
    (x, y) => cmp(x.kind, y.kind) || cmp(x.name, y.name),
  );

  // Classes: added/removed names and changed method sets for shared classes.
  const aClassMap = classMethodMap(a);
  const bClassMap = classMethodMap(b);
  const addedClassNames = [...bClassMap.keys()].filter((name) => !aClassMap.has(name)).sort(cmp);
  const removedClassNames = [...aClassMap.keys()].filter((name) => !bClassMap.has(name)).sort(cmp);
  const changedAll: ChangedClass[] = [];
  const sharedNames = [...aClassMap.keys()].filter((name) => bClassMap.has(name)).sort(cmp);
  for (const name of sharedNames) {
    const am = aClassMap.get(name);
    const bm = bClassMap.get(name);
    if (!am || !bm) continue;
    const addedMethods = bm.labels.filter((label) => !am.set.has(label));
    const removedMethods = am.labels.filter((label) => !bm.set.has(label));
    if (addedMethods.length === 0 && removedMethods.length === 0) continue;
    changedAll.push({
      name,
      addedMethods: truncated(addedMethods, limits.maxChangedClassMethods),
      removedMethods: truncated(removedMethods, limits.maxChangedClassMethods),
    });
  }
  const classes = {
    added: truncated(addedClassNames, limits.maxClasses),
    removed: truncated(removedClassNames, limits.maxClasses),
    changed: truncated(changedAll, limits.maxClasses),
  };

  // Methods: keyed by method ref.
  const methodMap = (project: ComparableProject): Map<string, MethodDiffItem> => {
    const map = new Map<string, MethodDiffItem>();
    for (const [key, m] of project.methods) {
      map.set(key, { key: m.key, label: m.label, className: m.className });
    }
    return map;
  };
  const methods = diffKeyed(
    methodMap(a),
    methodMap(b),
    limits.maxMethods,
    (x, y) => cmp(x.className, y.className) || cmp(x.label, y.label) || cmp(x.key, y.key),
  );

  // Shared method bodies: compare normalized bytecode lines where DEX data is available.
  const bodyChanges = collectBodyChanges(a, b, limits.maxBodyChanges, limits.maxBodyDiffLines);

  // Strings: capped and sorted.
  const stringMap = (project: ComparableProject): Map<string, string> => {
    const map = new Map<string, string>();
    for (const s of project.strings) {
      if (typeof s.text === 'string' && !map.has(s.text)) map.set(s.text, s.text);
    }
    return map;
  };
  const strings = diffKeyed(stringMap(a), stringMap(b), limits.maxStrings, cmp);

  // Native libraries by archive path.
  const nativeMap = (project: ComparableProject): Map<string, string> => {
    const map = new Map<string, string>();
    for (const lib of project.apk?.nativeLibs ?? []) {
      if (typeof lib.path === 'string' && !map.has(lib.path)) map.set(lib.path, lib.path);
    }
    return map;
  };
  const nativeLibs = diffKeyed(nativeMap(a), nativeMap(b), limits.maxNativeLibs, cmp);

  const metadata = metadataChanges(a, b);
  const totalChanges = permissions.added.length + permissions.removed.length
    + components.added.total + components.removed.total
    + classes.added.total + classes.removed.total + classes.changed.total
    + methods.added.total + methods.removed.total
    + bodyChanges.total
    + strings.added.total + strings.removed.total
    + nativeLibs.added.total + nativeLibs.removed.total;

  return {
    a: { name: a.name, size: a.size, formatLabel: a.formatLabel },
    b: { name: b.name, size: b.size, formatLabel: b.formatLabel },
    metadata,
    permissions,
    components,
    classes,
    methods,
    bodyChanges,
    strings,
    nativeLibs,
    totalChanges,
  };
}
