/**
 * Pure comparison of two analyzed projects.
 * Compares manifest metadata, permissions, components, classes (including
 * per-class method changes), methods, strings and native libraries. All lists
 * are deterministic (sorted) and capped so large APKs stay usable.
 */

import type { ManifestComponent } from './axml';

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
}

const DEFAULT_OPTIONS: Required<DiffOptions> = {
  maxStrings: 1000,
  maxMethods: 1000,
  maxClasses: 500,
  maxComponents: 500,
  maxNativeLibs: 500,
  maxChangedClassMethods: 50,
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
    strings,
    nativeLibs,
    totalChanges,
  };
}
