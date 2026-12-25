/**
 * Unified analysis pipeline: turns raw bytes into a Project model used by the UI.
 * Supports APK (multi-dex), standalone DEX, ELF (32/64-bit) and raw binary data.
 */

import {
  methodLabelFromRef, parseDex, parseFieldRef, scanDexRefs, shortClass,
  type DexClass, type DexFile, type DexMethod, type RawRef,
} from './dex';
import { inspectApkStreaming, type ApkInfo } from './apk';
import { inspectSplitApkArchive, loadSplitBaseResources, loadSplitBaseSigning } from './split-apk';
import { openZip, type ZipArchive } from './zip';
import {
  createProgress, memorySource, readExactAt,
  type ByteSource, type ProgressFn, type ProgressReporter,
} from './source';
import type { ManifestInfo } from './axml';
import { scanFile, type ScanReport } from './scan';
import { decodeDexSecrets, type DecodeProgress, type DecoderReport } from './decoder';
import { mergeDecoderFindings } from './decoder-scan';
import { decoderDetectedList } from '../i18n/decoder-text';
import { Sha256Hasher, sha256SourceHex } from './virustotal';
import { formatNumber, getLocale, translate, type Locale } from '../i18n/locale';
import { disasm } from './capstone';
import { parseApkSigningFromSource, type ApkSigningInfo } from './certificate';
import { parseResourceTable, type ResourceTableReport } from './resource-table';
import {
  elfFunctionCode, elfOffsetToVaddr, elfSectionForVaddr, elfVaddrToOffset, parseElf, readAsciiAtOffset,
  type ElfFunction, type ElfInfo,
} from './elf';

export type XrefKind = 'call' | 'field' | 'string' | 'type';

export interface XrefEntry {
  fromKey: string;
  fromLabel: string;
  addr: number;
  kind: XrefKind;
  targetKey: string;
  targetLabel: string;
  targetInProject: boolean;
}

export interface ProjectString {
  text: string;
  count: number;
  source: 'dex' | 'elf' | 'raw';
  offset?: number;
  /** Offset in project.bytes when the string lives in the loaded file itself. */
  hexOffset?: number;
  vaddr?: number;
  size: number;
  xrefs: number;
  section?: string;
}

export type SectionKind = 'header' | 'index' | 'code' | 'rodata' | 'data' | 'bss' | 'other';

export interface SectionItem {
  name: string;
  offset: number;
  size: number;
  vaddr?: number;
  kind: SectionKind;
  flags?: string;
}

export interface OverviewCard {
  label: string;
  value: string;
  hint?: string;
}

export interface MethodInfo {
  key: string;
  ref: string;
  dexIndex: number;
  dexName: string;
  method: DexMethod;
  className: string;
  packageName: string;
  label: string;
  isStatic: boolean;
  isConstructor: boolean;
  hasCode: boolean;
  argCount: number;
  returnType: string;
}

export interface ClassGroup {
  cls: DexClass;
  dexName: string;
  dexIndex: number;
  methods: MethodInfo[];
}

export interface XrefIndex {
  all: XrefEntry[];
  byTarget: Map<string, XrefEntry[]>;
  byFrom: Map<string, XrefEntry[]>;
  stringUses: Map<string, XrefEntry[]>;
}

export interface Project {
  id: string;
  name: string;
  format: 'apk' | 'dex' | 'elf' | 'raw';
  formatLabel: string;
  size: number;
  bytes: Uint8Array;
  /** Lazy range reader for source-backed files (APK bytes are not kept in memory). */
  readRange?: (offset: number, length: number) => Promise<Uint8Array>;
  arch: string;
  cards: OverviewCard[];
  manifest?: ManifestInfo;
  apk?: ApkInfo;
  /** Lazy ZIP archive for a regular APK (entry tree and bounded previews). */
  archive?: ZipArchive;
  elf?: ElfInfo;
  dexes: DexFile[];
  methods: Map<string, MethodInfo>;
  classes: ClassGroup[];
  strings: ProjectString[];
  sections: SectionItem[];
  xrefs: XrefIndex;
  /** Original heuristic malware-indicator scan (not an antivirus engine). */
  scan: ScanReport;
  /** Hidden-value decoder results for APK and DEX files. */
  decode?: DecoderReport;
  /** Lazily loaded signing certificates (APK only). */
  loadSigning?: () => Promise<ApkSigningInfo>;
  /** Lazily loaded resources.arsc report (APK only). */
  loadResources?: () => Promise<ResourceTableReport>;
  warnings: string[];
  analyzedAt: number;
  durationMs: number;
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function pushMap<T>(map: Map<string, T[]>, key: string, val: T): void {
  const arr = map.get(key);
  if (arr) arr.push(val);
  else map.set(key, [val]);
}

function makeXrefIndex(entries: XrefEntry[]): XrefIndex {
  const byTarget = new Map<string, XrefEntry[]>();
  const byFrom = new Map<string, XrefEntry[]>();
  const stringUses = new Map<string, XrefEntry[]>();
  for (const e of entries) {
    pushMap(byFrom, e.fromKey, e);
    pushMap(byTarget, e.targetKey, e);
    if (e.kind === 'string') pushMap(stringUses, e.targetKey, e);
  }
  return { all: entries, byTarget, byFrom, stringUses };
}

function methodToInfo(m: DexMethod, dex: DexFile, cls?: DexClass): MethodInfo {
  const info: MethodInfo = {
    key: m.ref,
    ref: m.ref,
    dexIndex: dex.index,
    dexName: dex.name,
    method: m,
    className: cls?.name ?? m.classType,
    packageName: cls?.packageName ?? '',
    label: m.label,
    isStatic: m.isStatic,
    isConstructor: m.constructor,
    hasCode: m.codeOff !== 0,
    argCount: m.proto.params.length + (m.isStatic ? 0 : 1),
    returnType: m.proto.returnType,
  };
  return info;
}

function dexSectionKind(name: string): SectionKind {
  if (name === 'header') return 'header';
  if (name === 'data') return 'data';
  if (name.endsWith('_ids') || name === 'class_defs' || name === 'map_list') return 'index';
  return 'other';
}

const MAX_PROJECT_STRINGS = 1_000_000;
const RAW_READ_LIMIT = 48 * 1024 * 1024;
const MAX_WHOLE_FILE = 192 * 1024 * 1024;
const MAX_XREF_SCAN_METHODS = 1_000_000;
const MAX_XREF_ENTRIES = 5_000_000;
const XREF_CHUNK_METHODS = 1_500;
type XrefLabelCache = Map<string, string>;

function stripDir(name: string): string {
  return name.replace(/^.*[\\/]/, '');
}

/** Whole-buffer SHA-256 (lower-case hex) without copying the input. */
function sha256HexOfBytes(bytes: Uint8Array): string {
  const hasher = new Sha256Hasher();
  hasher.update(bytes);
  return hasher.digestHex();
}

function dexStringsLimited(dexes: DexFile[], singleDex: boolean, maxUnique: number): { strings: ProjectString[]; dropped: number } {
  const map = new Map<string, ProjectString>();
  let dropped = 0;
  for (const dex of dexes) {
    for (let i = 0; i < dex.strings.length; i++) {
      const text = dex.strings[i];
      if (!text) continue;
      let s = map.get(text);
      if (!s) {
        if (map.size >= maxUnique) { dropped++; continue; }
        s = {
          text, count: 0, source: 'dex', size: text.length, xrefs: 0,
          offset: singleDex ? dex.stringOffsets[i] : undefined,
          hexOffset: singleDex ? dex.stringOffsets[i] : undefined,
        };
        map.set(text, s);
      }
      s.count++;
    }
  }
  return { strings: [...map.values()], dropped };
}

function rawRefToEntry(raw: RawRef, definedMethods: Map<string, MethodInfo>, labels: XrefLabelCache): XrefEntry {
  let targetLabel: string;
  if (raw.kind === 'string') {
    targetLabel = raw.target;
  } else {
    // Many refs share a target; reuse one label string per target to keep big indexes small.
    const cacheKey = `${raw.kind}\u0000${raw.target}`;
    const cached = labels.get(cacheKey);
    if (cached !== undefined) {
      targetLabel = cached;
    } else {
      if (raw.kind === 'call') targetLabel = methodLabelFromRef(raw.target);
      else if (raw.kind === 'field') {
        const f = parseFieldRef(raw.target);
        targetLabel = f ? `${shortClass(f.classType)}.${f.name}` : raw.target;
      } else targetLabel = shortClass(raw.target);
      labels.set(cacheKey, targetLabel);
    }
  }
  return {
    fromKey: raw.fromRef, fromLabel: raw.fromLabel, addr: raw.addr, kind: raw.kind,
    targetKey: raw.target, targetLabel,
    targetInProject: raw.kind === 'call' && definedMethods.has(raw.target),
  };
}

function dexXrefEntries(dexes: DexFile[], definedMethods: Map<string, MethodInfo>): XrefEntry[] {
  const out: XrefEntry[] = [];
  const labels: XrefLabelCache = new Map();
  for (const dex of dexes) {
    for (const raw of scanDexRefs(dex)) out.push(rawRefToEntry(raw, definedMethods, labels));
  }
  return out;
}

function shannonEntropy(bytes: Uint8Array): number {
  if (bytes.length === 0) return 0;
  const counts = new Uint32Array(256);
  const step = bytes.length > 500_000 ? Math.ceil(bytes.length / 500_000) : 1;
  let n = 0;
  for (let i = 0; i < bytes.length; i += step) { counts[bytes[i]]++; n++; }
  let h = 0;
  for (let i = 0; i < 256; i++) {
    const c = counts[i];
    if (c) { const p = c / n; h -= p * Math.log2(p); }
  }
  return h;
}

function printableRatio(bytes: Uint8Array, sample = 4096): number {
  const n = Math.min(bytes.length, sample);
  if (n === 0) return 0;
  let ok = 0;
  for (let i = 0; i < n; i++) {
    const b = bytes[i];
    if (b === 9 || b === 10 || b === 13 || (b >= 0x20 && b <= 0x7e)) ok++;
  }
  return ok / n;
}

function decoderProgressText(locale: Locale, p: DecodeProgress, base: number, span: number): { percent: number; label: string; detail: string } {
  if (p.phase === 'detect') {
    return {
      percent: base,
      label: translate(locale, 'analyze.decodeTitle'),
      detail: translate(locale, 'analyze.decodeDetectDetail'),
    };
  }
  if (p.phase === 'done') {
    return {
      percent: base + span,
      label: translate(locale, 'analyze.decodeDone'),
      detail: translate(locale, 'analyze.decodeDoneDetail', {
        decoded: formatNumber(p.decoded, locale),
        threats: formatNumber(p.threats, locale),
        unresolved: formatNumber(p.unresolved, locale),
      }),
    };
  }
  const fraction = p.total > 0 ? Math.min(1, p.done / p.total) : 0;
  const list = p.detected.length > 0
    ? decoderDetectedList(locale, p.detected.slice(0, 6))
    : translate(locale, 'analyze.decodeNoCipher');
  return {
    percent: base + span * fraction,
    label: translate(locale, 'analyze.decodeRun'),
    detail: translate(locale, 'analyze.decodeDetail', {
      list, done: formatNumber(p.done, locale), total: formatNumber(p.total, locale),
    }),
  };
}

function buildDexProject(name: string, bytes: Uint8Array, dex: DexFile, decode?: DecoderReport): Project {
  const locale = getLocale();
  const classes: ClassGroup[] = [];
  const methods = new Map<string, MethodInfo>();
  for (const cls of dex.classes) {
    const list: MethodInfo[] = [];
    for (const m of [...cls.directMethods, ...cls.virtualMethods]) {
      const mi = methodToInfo(m, dex, cls);
      list.push(mi);
      if (!methods.has(mi.key)) methods.set(mi.key, mi);
    }
    classes.push({ cls, dexName: dex.name, dexIndex: dex.index, methods: list });
  }
  const xrefs = makeXrefIndex(dexXrefEntries([dex], methods));
  const { strings, dropped } = dexStringsLimited([dex], true, MAX_PROJECT_STRINGS);
  const warnings: string[] = [];
  if (dropped > 0) {
    warnings.push(translate(locale, 'analyze.warnStringLimit', { dropped: formatNumber(dropped, locale) }));
  }
  for (const s of strings) s.xrefs = xrefs.stringUses.get(s.text)?.length ?? 0;
  const sections: SectionItem[] = dex.sections.map((s) => ({
    name: s.name, offset: s.offset, size: s.size, kind: dexSectionKind(s.name),
  }));
  const fieldCount = dex.classes.reduce((n, c) => n + c.staticFields.length + c.instanceFields.length, 0);
  const h = dex.header;
  const scan = mergeDecoderFindings(
    scanFile({ format: 'dex', size: bytes.length, dexes: [dex], strings, xrefs, fileSha256: sha256HexOfBytes(bytes) }, locale),
    decode,
    locale,
  );
  const project: Project = {
    id: `dex-${Date.now()}`,
    name,
    format: 'dex',
    formatLabel: `DEX v${h.version}`,
    size: bytes.length,
    bytes,
    arch: 'Dalvik bytecode',
    cards: [
      { label: translate(locale, 'analyze.card.format'), value: `DEX ${h.version}`, hint: translate(locale, 'analyze.hint.header', { size: `${h.headerSize} B` }) },
      { label: translate(locale, 'analyze.card.size'), value: formatBytes(bytes.length), hint: translate(locale, 'analyze.bytesCount', { count: formatNumber(bytes.length, locale) }) },
      { label: translate(locale, 'analyze.card.classes'), value: String(dex.classes.length), hint: translate(locale, 'analyze.hint.types', { count: formatNumber(dex.types.length, locale) }) },
      { label: translate(locale, 'analyze.card.methods'), value: String(dex.methods.length), hint: translate(locale, 'analyze.hint.methodRefs', { count: formatNumber(dex.methodRefs.length, locale) }) },
      { label: translate(locale, 'analyze.card.fields'), value: String(fieldCount), hint: translate(locale, 'analyze.hint.fieldRefs', { count: formatNumber(dex.fieldRefs.length, locale) }) },
      { label: translate(locale, 'analyze.card.strings'), value: String(dex.strings.length), hint: 'string_ids' },
      { label: translate(locale, 'analyze.card.protos'), value: String(dex.protos.length), hint: 'proto_ids' },
      { label: translate(locale, 'analyze.card.checksum'), value: `0x${(h.checksum >>> 0).toString(16).padStart(8, '0')}`, hint: 'Adler-32' },
    ],
    dexes: [dex],
    methods,
    classes,
    strings,
    sections,
    xrefs,
    scan,
    decode,
    warnings,
    analyzedAt: Date.now(),
    durationMs: 0,
  };
  return project;
}

function yieldToEventLoop(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

interface BuildApkOptions {
  size: number;
  readRange: (offset: number, length: number) => Promise<Uint8Array>;
  fileSha256?: string;
  loadSigning?: () => Promise<ApkSigningInfo>;
  loadResources?: () => Promise<ResourceTableReport>;
  report: (percent: number, label: string, detail?: string) => void;
  forceReport: (percent: number, label: string, detail?: string) => void;
  forceDecode: (percent: number, label: string, detail: string | undefined, decode: DecodeProgress) => void;
}

async function buildApkProjectStreaming(name: string, apk: ApkInfo, opts: BuildApkOptions): Promise<Project> {
  const locale = getLocale();
  const classes: ClassGroup[] = [];
  const methods = new Map<string, MethodInfo>();
  const seenClasses = new Set<string>();
  const seenMethods = new Set<string>();
  const totalClasses = apk.dexes.reduce((n, d) => n + d.classes.length, 0);
  let processedClasses = 0;
  let lastYield = Date.now();
  opts.report(81, translate(locale, 'analyze.classesIndex'), translate(locale, 'analyze.classesIndexTotal', { total: formatNumber(totalClasses, locale) }));

  for (let di = 0; di < apk.dexes.length; di++) {
    const dex = apk.dexes[di];
    for (const cls of dex.classes) {
      processedClasses++;
      if (!seenClasses.has(cls.descriptor)) {
        seenClasses.add(cls.descriptor);
        const list: MethodInfo[] = [];
        const directCount = cls.directMethods.length;
        const total = directCount + cls.virtualMethods.length;
        for (let mi = 0; mi < total; mi++) {
          const m = mi < directCount ? cls.directMethods[mi] : cls.virtualMethods[mi - directCount];
          const info = methodToInfo(m, dex, cls);
          list.push(info);
          if (!seenMethods.has(info.key)) { seenMethods.add(info.key); methods.set(info.key, info); }
        }
        classes.push({ cls, dexName: dex.name, dexIndex: dex.index, methods: list });
      }
      if (processedClasses % 400 === 0 || processedClasses === totalClasses) {
        const fraction = totalClasses > 0 ? processedClasses / totalClasses : 1;
        opts.report(81 + 7 * fraction, translate(locale, 'analyze.classesIndex'),
          translate(locale, 'analyze.classesIndexDetail', {
            done: formatNumber(processedClasses, locale), total: formatNumber(totalClasses, locale),
          }));
        if (Date.now() - lastYield > 40) {
          await yieldToEventLoop();
          lastYield = Date.now();
        }
      }
    }
  }

  opts.report(88, translate(locale, 'analyze.stringsIndex'), translate(locale, 'analyze.stringsIndexDetail', { count: formatNumber(apk.dexes.length, locale) }));
  await yieldToEventLoop();
  const { strings, dropped } = dexStringsLimited(apk.dexes, false, MAX_PROJECT_STRINGS);
  const warnings = [...apk.warnings, ...(apk.manifest?.warnings ?? [])];
  if (dropped > 0) {
    warnings.push(translate(locale, 'analyze.warnStringLimitKept', {
      dropped: formatNumber(dropped, locale), kept: formatNumber(MAX_PROJECT_STRINGS, locale),
    }));
  }

  // Xref scan is chunked so the progress bar paints and the WebView stays responsive.
  const totalMethodsAll = apk.dexes.reduce((n, d) => n + d.methods.length, 0);
  const scanCapMethods = Math.min(totalMethodsAll, MAX_XREF_SCAN_METHODS);
  const xrefEntries: XrefEntry[] = [];
  const xrefLabels: XrefLabelCache = new Map();
  let scannedMethods = 0;
  let scanLimited = false;
  const reportScan = (): void => {
    opts.report(90 + 4 * Math.min(1, scannedMethods / Math.max(1, scanCapMethods)), translate(locale, 'analyze.xrefs'),
      translate(locale, 'analyze.xrefDetail', {
        refs: formatNumber(xrefEntries.length, locale), methods: formatNumber(scannedMethods, locale),
      }));
  };
  reportScan();
  outer: for (const dex of apk.dexes) {
    for (let start = 0; start < dex.methods.length; start += XREF_CHUNK_METHODS) {
      const remainingMethods = MAX_XREF_SCAN_METHODS - scannedMethods;
      const remainingRefs = MAX_XREF_ENTRIES - xrefEntries.length;
      if (remainingMethods <= 0 || remainingRefs <= 0) { scanLimited = true; break outer; }
      const end = Math.min(dex.methods.length, start + XREF_CHUNK_METHODS, start + remainingMethods);
      const chunk = scanDexRefs(dex, { from: start, to: end, maxRefs: remainingRefs });
      for (const raw of chunk) xrefEntries.push(rawRefToEntry(raw, methods, xrefLabels));
      // Release decoded instruction caches; CodeView reparses a method on demand.
      for (let mi = start; mi < end; mi++) {
        const scanned = dex.methods[mi];
        scanned.codeLoaded = false;
        scanned.code = undefined;
      }
      scannedMethods += end - start;
      reportScan();
      await yieldToEventLoop();
      if (xrefEntries.length >= MAX_XREF_ENTRIES) { scanLimited = true; break outer; }
      if (scannedMethods >= MAX_XREF_SCAN_METHODS) {
        if (scannedMethods < totalMethodsAll) scanLimited = true;
        break outer;
      }
    }
  }
  if (scanLimited || (scannedMethods < totalMethodsAll && scanCapMethods < totalMethodsAll)) {
    warnings.push(translate(locale, 'analyze.warnXrefLimited', {
      refs: formatNumber(xrefEntries.length, locale), done: formatNumber(scannedMethods, locale),
      total: formatNumber(totalMethodsAll, locale),
    }));
  }
  const xrefs = makeXrefIndex(xrefEntries);
  opts.report(94, translate(locale, 'analyze.indexReady'));
  await yieldToEventLoop();
  for (const s of strings) s.xrefs = xrefs.stringUses.get(s.text)?.length ?? 0;

  opts.forceReport(94, translate(locale, 'analyze.decodeTitle'), translate(locale, 'analyze.decodeDetect'));
  await yieldToEventLoop();
  const m = apk.manifest;
  const decode = await decodeDexSecrets({
    dexes: apk.dexes,
    strings,
    ...(m?.packageName ? { packageName: m.packageName } : {}),
    ...(m?.appLabel ? { appLabel: m.appLabel } : {}),
    fileName: name,
  }, (p) => {
    const view = decoderProgressText(locale, p, 94, 5);
    opts.forceDecode(Math.min(99, view.percent), view.label, view.detail, p);
  });

  opts.forceReport(99, translate(locale, 'analyze.securityScan'), translate(locale, 'analyze.securityScanDetail'));
  await yieldToEventLoop();
  const scan = mergeDecoderFindings(scanFile({
    format: 'apk',
    size: opts.size,
    ...(opts.fileSha256 ? { fileSha256: opts.fileSha256 } : {}),
    ...(apk.manifest ? { manifest: apk.manifest } : {}),
    apk,
    dexes: apk.dexes,
    strings,
    xrefs,
  }, locale), decode, locale);

  const multiDex = apk.dexes.length > 1;
  const sections: SectionItem[] = [];
  for (const dex of apk.dexes) {
    for (const s of dex.sections) {
      sections.push({
        name: multiDex ? `${dex.name} · ${s.name}` : s.name, offset: s.offset, size: s.size, kind: dexSectionKind(s.name),
      });
    }
  }
  const methodCount = methods.size;
  const abis = [...new Set(apk.nativeLibs.map((l) => l.abi))];
  const cards: OverviewCard[] = [
    { label: translate(locale, 'analyze.card.application'), value: m?.appLabel || m?.packageName || name, hint: m?.packageName },
    { label: translate(locale, 'analyze.card.version'), value: m?.versionName ? `${m.versionName}${m.versionCode !== undefined ? ` (${m.versionCode})` : ''}` : '—', hint: 'versionName (versionCode)' },
    {
      label: translate(locale, 'analyze.card.size'),
      value: formatBytes(opts.size),
      hint: apk.splits && apk.splits.length > 0
        ? translate(locale, 'overview.split.cardHint', { count: formatNumber(apk.splits.length, locale), base: apk.splitBaseName ?? '—' })
        : translate(locale, 'analyze.hint.zipEntries', { count: formatNumber(apk.entries.length, locale) }),
    },
    { label: translate(locale, 'analyze.card.sdk'), value: m ? `${m.minSdk ?? '?'} → ${m.targetSdk ?? '?'}` : '—', hint: 'minSdk → targetSdk' },
    { label: translate(locale, 'analyze.card.dexFiles'), value: String(apk.dexes.length), hint: apk.dexNames.join(', ') || translate(locale, 'analyze.hint.none') },
    { label: translate(locale, 'analyze.card.classes'), value: String(classes.length), hint: translate(locale, 'analyze.hint.methods', { count: formatNumber(methodCount, locale) }) },
    { label: translate(locale, 'analyze.card.strings'), value: String(strings.length), hint: translate(locale, 'analyze.hint.dexStringPool') },
    { label: translate(locale, 'analyze.card.nativeLibs'), value: String(apk.nativeLibs.length), hint: abis.length ? abis.join(', ') : translate(locale, 'analyze.hint.none') },
  ];
  return {
    id: `apk-${Date.now()}`,
    name,
    format: 'apk',
    formatLabel: 'Android APK',
    size: opts.size,
    bytes: new Uint8Array(0),
    readRange: opts.readRange,
    arch: apk.nativeLibs.length ? 'Dalvik bytecode + native' : 'Dalvik bytecode',
    cards,
    manifest: m,
    apk,
    dexes: apk.dexes,
    methods,
    classes,
    strings,
    sections,
    xrefs,
    scan,
    decode,
    ...(opts.loadSigning ? { loadSigning: opts.loadSigning } : {}),
    ...(opts.loadResources ? { loadResources: opts.loadResources } : {}),
    warnings,
    analyzedAt: Date.now(),
    durationMs: 0,
  };
}

function elfSectionKind(name: string, flags: number, type: number): SectionKind {
  if (flags & 0x4) return 'code';
  if (type === 8 || name === '.bss') return 'bss';
  if (name.startsWith('.rodata') || name === '.comment' || name === '.note' || name.startsWith('.note.')) return 'rodata';
  if (name === '.data' || name.startsWith('.data.') || name === '.got' || name === '.got.plt' || name === '.init_array' || name === '.fini_array') return 'data';
  if (name === '.dynstr' || name === '.dynsym' || name === '.symtab' || name === '.strtab' || name === '.shstrtab'
    || name === '.hash' || name === '.gnu.hash' || name.startsWith('.rela') || name === '.rel' || name === '.dynamic') return 'index';
  return 'other';
}

interface RawString { text: string; offset: number; size: number }

export function extractAsciiStrings(bytes: Uint8Array, minLen = 4): RawString[] {
  const out: RawString[] = [];
  let start = -1;
  for (let i = 0; i <= bytes.length; i++) {
    const b = i < bytes.length ? bytes[i] : 0;
    const printable = b >= 0x20 && b <= 0x7e;
    if (printable) {
      if (start < 0) start = i;
    } else {
      if (start >= 0 && i - start >= minLen) {
        let text = '';
        for (let k = start; k < i; k++) text += String.fromCharCode(bytes[k]);
        out.push({ text, offset: start, size: i - start });
        if (out.length >= 60000) return out;
      }
      start = -1;
    }
  }
  return out;
}

function elfStrings(bytes: Uint8Array, elf: ElfInfo): ProjectString[] {
  const map = new Map<string, ProjectString>();
  for (const raw of extractAsciiStrings(bytes, 4)) {
    const sec = elf.sections.find((s) => s.offset <= raw.offset && raw.offset < s.offset + s.size);
    if (sec) {
      if (!(sec.flags & 0x2)) continue; // SHF_ALLOC only: skip .symtab/.strtab/.shstrtab noise
    }
    const existing = map.get(raw.text);
    if (existing) { existing.count++; continue; }
    const vaddr = elfOffsetToVaddr(elf, raw.offset);
    map.set(raw.text, {
      text: raw.text, count: 1, source: 'elf', size: raw.size, xrefs: 0,
      offset: raw.offset, hexOffset: raw.offset, vaddr, section: sec?.name,
    });
  }
  return [...map.values()];
}

function rawStrings(bytes: Uint8Array): ProjectString[] {
  const map = new Map<string, ProjectString>();
  for (const raw of extractAsciiStrings(bytes, 4)) {
    const existing = map.get(raw.text);
    if (existing) { existing.count++; continue; }
    map.set(raw.text, {
      text: raw.text, count: 1, source: 'raw', size: raw.size, xrefs: 0, offset: raw.offset, hexOffset: raw.offset,
    });
  }
  return [...map.values()];
}

async function collectElfXrefs(elf: ElfInfo, bytes: Uint8Array): Promise<XrefEntry[]> {
  const out: XrefEntry[] = [];
  let scanned = 0;
  for (const fn of elf.functions) {
    if (scanned >= 1500) break;
    if (fn.size <= 0 || fn.size > 0x8000) continue;
    const fc = elfFunctionCode(bytes, elf, fn);
    if (!fc) continue;
    scanned++;
    const insns = await disasm(fc.code, fc.address, fc.arch, 3000);
    for (const insn of insns) {
      const isCall = insn.mnemonic === 'call' || insn.mnemonic === 'callq' || insn.mnemonic === 'bl' || insn.mnemonic === 'blx';
      if (!isCall) continue;
      const m = /^#?0x([0-9a-f]+)$/i.exec(insn.opStr);
      if (!m) continue;
      let target = parseInt(m[1], 16);
      if (fc.arch === 'arm' || fc.arch === 'thumb') target &= ~1;
      const tf = elf.functionByAddr.get(target);
      if (!tf) continue;
      out.push({
        fromKey: fn.key, fromLabel: fn.name, addr: insn.address, kind: 'call',
        targetKey: tf.key, targetLabel: tf.name, targetInProject: true,
      });
    }
  }
  return out;
}

async function buildElfProject(name: string, bytes: Uint8Array): Promise<Project> {
  const locale = getLocale();
  const elf = parseElf(bytes);
  const xrefs = makeXrefIndex(await collectElfXrefs(elf, bytes));
  const strings = elfStrings(bytes, elf);
  const sections: SectionItem[] = elf.sections
    .filter((s) => s.type !== 0 && s.index !== 0 && s.name !== '')
    .map((s) => {
      const flags = `${s.flags & 0x2 ? 'A' : '-'}${s.flags & 0x1 ? 'W' : '-'}${s.flags & 0x4 ? 'X' : '-'}`;
      return { name: s.name, offset: s.offset, size: s.size, vaddr: s.addr || undefined, kind: elfSectionKind(s.name, s.flags, s.type), flags };
    });
  const exported = elf.functions.filter((f) => f.exported).length;
  const sec = elf.security;
  const hardening = [
    sec.nx === false ? translate(locale, 'analyze.hardening.noNx') : 'NX',
    sec.canary ? translate(locale, 'analyze.hardening.canary') : translate(locale, 'analyze.hardening.noCanary'),
    sec.relro === 'none' ? translate(locale, 'analyze.hardening.relroNone') : `${sec.relro} RELRO`,
    sec.pie === true ? 'PIE' : sec.pie === false ? translate(locale, 'analyze.hardening.noPie') : translate(locale, 'analyze.hardening.dso'),
  ].join(' · ');
  const cards: OverviewCard[] = [
    { label: translate(locale, 'analyze.card.format'), value: elf.typeLabel, hint: `${elf.endian}-endian ELF${elf.bits}` },
    { label: translate(locale, 'analyze.card.architecture'), value: `${elf.machineLabel} · ${elf.bits}-bit`, hint: `e_machine ${elf.machine}` },
    { label: translate(locale, 'analyze.card.entryPoint'), value: `0x${elf.entry.toString(16)}`, hint: elf.entry ? 'e_entry' : translate(locale, 'analyze.hint.sharedObjectNone') },
    { label: translate(locale, 'analyze.card.size'), value: formatBytes(bytes.length), hint: translate(locale, 'analyze.hint.sectionsSegments', { sections: formatNumber(elf.sections.length, locale), segments: formatNumber(elf.segments.length, locale) }) },
    { label: translate(locale, 'analyze.card.functions'), value: String(elf.functions.length), hint: translate(locale, 'analyze.hint.exportedCount', { count: formatNumber(exported, locale) }) },
    { label: translate(locale, 'analyze.card.imports'), value: String(elf.imports.length), hint: elf.needed.length ? elf.needed.join(', ') : translate(locale, 'analyze.hint.undefinedSymbols') },
    { label: translate(locale, 'analyze.card.strings'), value: String(strings.length), hint: translate(locale, 'analyze.hint.allocatedSections') },
    { label: translate(locale, 'analyze.card.hardening'), value: hardening, hint: elf.hasSymtab ? translate(locale, 'analyze.hint.notStripped') : translate(locale, 'analyze.hint.stripped') },
  ];
  const scan = scanFile({ format: 'elf', size: bytes.length, elf, dexes: [], strings, fileSha256: sha256HexOfBytes(bytes) }, locale);
  return {
    id: `elf-${Date.now()}`,
    name,
    format: 'elf',
    formatLabel: `ELF${elf.bits} · ${elf.machineLabel}`,
    size: bytes.length,
    bytes,
    arch: elf.machineLabel,
    cards,
    elf,
    dexes: [],
    methods: new Map(),
    classes: [],
    strings,
    sections,
    xrefs,
    scan,
    warnings: elf.warnings,
    analyzedAt: Date.now(),
    durationMs: 0,
  };
}

function buildRawProject(name: string, bytes: Uint8Array, fileSha256?: string): Project {
  const locale = getLocale();
  const strings = rawStrings(bytes);
  const entropy = shannonEntropy(bytes);
  const ratio = printableRatio(bytes);
  const guessKey = bytes.length === 0 ? 'analyze.raw.guess.empty' : ratio > 0.9 ? 'analyze.raw.guess.text' : bytes.every((b) => b === 0) ? 'analyze.raw.guess.zero' : 'analyze.raw.guess.binary';
  const guess = translate(locale, guessKey);
  const entropyText = entropy.toFixed(2).replace('.', locale === 'tr' ? ',' : '.');
  const cards: OverviewCard[] = [
    { label: translate(locale, 'analyze.card.format'), value: translate(locale, 'analyze.raw.value'), hint: translate(locale, 'analyze.hint.looksLike', { guess }) },
    { label: translate(locale, 'analyze.card.size'), value: formatBytes(bytes.length), hint: translate(locale, 'analyze.bytesCount', { count: formatNumber(bytes.length, locale) }) },
    { label: translate(locale, 'analyze.card.entropy'), value: `${entropyText} ${translate(locale, 'analyze.entropyUnit')}`, hint: entropy > 7.2 ? translate(locale, 'analyze.hint.entropyPacked') : entropy > 5 ? translate(locale, 'analyze.hint.entropyMixed') : translate(locale, 'analyze.hint.entropyLow') },
    { label: translate(locale, 'analyze.card.strings'), value: String(strings.length), hint: translate(locale, 'analyze.hint.ascii') },
  ];
  const scan = scanFile({
    format: 'raw',
    size: bytes.length,
    dexes: [],
    strings,
    entropy,
    ...(fileSha256 ? { fileSha256 } : {}),
  }, locale);
  return {
    id: `raw-${Date.now()}`,
    name,
    format: 'raw',
    formatLabel: translate(locale, 'analyze.raw.value'),
    size: bytes.length,
    bytes,
    arch: guess,
    cards,
    dexes: [],
    methods: new Map(),
    classes: [],
    strings,
    sections: [{ name: 'raw bytes', offset: 0, size: bytes.length, kind: 'data' }],
    xrefs: { all: [], byTarget: new Map(), byFrom: new Map(), stringUses: new Map() },
    scan,
    warnings: [],
    analyzedAt: Date.now(),
    durationMs: 0,
  };
}

async function readSourceBytes(
  source: ByteSource,
  reporter: ProgressReporter,
  startPercent: number,
  endPercent: number,
  label: string,
  maxBytes = Number.POSITIVE_INFINITY,
): Promise<{ bytes: Uint8Array; truncated: boolean }> {
  const limit = Math.max(0, Math.floor(Math.min(source.size, maxBytes)));
  const span = endPercent - startPercent;
  const bytes = await readExactAt(source, 0, limit, (done, all) => {
    reporter.report(startPercent + span * (all > 0 ? done / all : 1), label, `${formatBytes(done)} / ${formatBytes(all)}`);
  });
  return { bytes, truncated: bytes.length < source.size };
}

async function fallbackRaw(name: string, source: ByteSource, message: string, reporter: ProgressReporter): Promise<Project> {
  const locale = getLocale();
  let prefix: Uint8Array = new Uint8Array(0);
  let note = message;
  try {
    const len = Math.min(source.size, 8 * 1024 * 1024);
    if (len > 0) prefix = await readExactAt(source, 0, len);
  } catch (readErr) {
    prefix = new Uint8Array(0);
    note = translate(locale, 'analyze.warnRawReadFailed', { message, error: (readErr as Error).message });
  }
  reporter.report(96, translate(locale, 'analyze.fallbackRaw'), note);
  const raw = buildRawProject(name, prefix);
  raw.size = source.size;
  const sizeCard = raw.cards.find((c) => c.label === translate(locale, 'analyze.card.size'));
  if (sizeCard) {
    sizeCard.value = formatBytes(source.size);
    sizeCard.hint = translate(locale, 'analyze.rawPreviewHint', {
      bytes: formatNumber(source.size, locale), preview: formatBytes(prefix.length),
    });
  }
  raw.warnings.push(translate(locale, 'analyze.warnAnalysisFailed', { message }));
  return raw;
}

/**
 * Analyze any supported file through a chunked ByteSource (Android bridge,
 * browser File or in-memory sample). Progress is determinate and monotonic.
 */
export async function analyzeSource(name: string, source: ByteSource, onProgress?: ProgressFn): Promise<Project> {
  const started = Date.now();
  const locale = getLocale();
  const reporter = createProgress(onProgress);
  reporter.force(0, translate(locale, 'analyze.readingFile'), `${formatBytes(source.size)} · ${source.name}`);
  let project: Project | null = null;
  try {
    const headLen = Math.min(112, Math.max(0, source.size));
    const head = headLen > 0 ? await readExactAt(source, 0, headLen) : new Uint8Array(0);
    const isDex = head.length >= 8 && head[0] === 0x64 && head[1] === 0x65 && head[2] === 0x78 && head[3] === 0x0a;
    const isElf = head.length >= 4 && head[0] === 0x7f && head[1] === 0x45 && head[2] === 0x4c && head[3] === 0x46;
    const isZipMagic = head.length >= 4 && head[0] === 0x50 && head[1] === 0x4b
      && (head[2] === 0x03 || head[2] === 0x05 || head[2] === 0x07);

    if (isDex) {
      if (source.size > MAX_WHOLE_FILE) {
        throw new Error(translate(locale, 'analyze.warnDexTooBig', { size: formatBytes(source.size) }));
      }
      const reading = translate(locale, 'analyze.dexReading');
      reporter.report(2, reading, formatBytes(source.size));
      const { bytes } = await readSourceBytes(source, reporter, 2, 70, reading);
      reporter.force(74, translate(locale, 'analyze.dexParsing'), stripDir(name));
      await yieldToEventLoop();
      const dex = parseDex(bytes, stripDir(name), 0);
      reporter.force(76, translate(locale, 'analyze.decodeTitle'), translate(locale, 'analyze.decodeDetect'));
      await yieldToEventLoop();
      const decode = await decodeDexSecrets({
        dexes: [dex],
        strings: dex.strings.map((text) => ({ text })),
        fileName: name,
      }, (p) => {
        const view = decoderProgressText(locale, p, 76, 21);
        reporter.forceDecode(Math.min(98, view.percent), view.label, view.detail, p);
      });
      reporter.force(98, translate(locale, 'analyze.securityScan'), translate(locale, 'analyze.securityScanDetail'));
      await yieldToEventLoop();
      project = buildDexProject(name, bytes, dex, decode);
    } else if (isElf) {
      if (source.size > MAX_WHOLE_FILE) {
        throw new Error(translate(locale, 'analyze.warnElfTooBig', { size: formatBytes(source.size) }));
      }
      const reading = translate(locale, 'analyze.elfReading');
      reporter.report(2, reading, formatBytes(source.size));
      const { bytes } = await readSourceBytes(source, reporter, 2, 70, reading);
      reporter.force(76, translate(locale, 'analyze.elfParsing'), stripDir(name));
      await yieldToEventLoop();
      project = await buildElfProject(name, bytes);
    } else if (isZipMagic) {
      // Open the ZIP directory once; if it is not an APK, fall through to raw.
      const zipReading = translate(locale, 'analyze.zipReading');
      reporter.report(2, zipReading);
      let archive: ZipArchive | null = null;
      try {
        archive = await openZip(source, {
          onDirectoryProgress: (done, total) => reporter.report(
            2 + 8 * (total > 0 ? done / total : 1),
            zipReading,
            `${formatBytes(done)} / ${formatBytes(total)}`,
          ),
        });
      } catch (zipErr) {
        // A corrupt or unreadable ZIP is handled as raw data below.
        archive = null;
        reporter.report(8, translate(locale, 'analyze.zipFailed'), (zipErr as Error).message);
      }
      const isApk = archive !== null
        && archive.entries.some((e) => e.name === 'AndroidManifest.xml' || /^classes\d*\.dex$/.test(e.name));
      const splitEntries = archive !== null && !isApk
        ? archive.entries.filter((e) => !e.isDirectory && /\.apk$/i.test(e.name))
        : [];
      if (isApk && archive) {
        // Exact dropper sample-hash matching needs the whole-file digest. The
        // hash is computed in its own pass before APK inspection.
        const fileSha256 = await sha256SourceHex(source, (done, total) => {
          reporter.report(10 + 2 * (total > 0 ? done / total : 1), translate(locale, 'analyze.hashTitle'), `${formatBytes(done)} / ${formatBytes(total)}`);
        });
        reporter.force(12, translate(locale, 'analyze.zipReady'), translate(locale, 'analyze.zipReadyDetail', {
          count: formatNumber(archive.entries.length, locale), size: formatBytes(source.size),
        }));
        await yieldToEventLoop();
        const readRange = (offset: number, length: number): Promise<Uint8Array> => source.read(offset, length);
        const apk = await inspectApkStreaming(source, name, {
          archive,
          startPercent: 12,
          endPercent: 80,
          onProgress: (percent, label, detail) => reporter.report(percent, label, detail),
        });
        reporter.force(81, translate(locale, 'analyze.classesIndex'));
        await yieldToEventLoop();
        const maxResourcesBytes = 64 * 1024 * 1024;
        project = await buildApkProjectStreaming(name, apk, {
          size: source.size,
          readRange,
          fileSha256,
          loadSigning: () => parseApkSigningFromSource({ size: source.size, read: readRange }),
          loadResources: async () => {
            const entry = archive.entry('resources.arsc');
            if (!entry) {
              return { packages: [], entries: [], totalEntries: 0, truncated: false, warnings: ['resources.arsc is missing'] };
            }
            if (entry.originalSize > maxResourcesBytes) {
              return { packages: [], entries: [], totalEntries: 0, truncated: true, warnings: [`resources.arsc is too large (${entry.originalSize} bytes)`] };
            }
            try {
              const resBytes = await archive.readEntry(entry, { maxBytes: maxResourcesBytes });
              return parseResourceTable(resBytes);
            } catch (e) {
              return { packages: [], entries: [], totalEntries: 0, truncated: false, warnings: [(e as Error).message] };
            }
          },
          report: (percent, label, detail) => reporter.report(percent, label, detail),
          forceReport: (percent, label, detail) => reporter.force(percent, label, detail),
          forceDecode: (percent, label, detail, decodeState) => reporter.forceDecode(percent, label, detail, decodeState),
        });
        project.readRange = readRange;
        project.archive = archive;
      } else if (archive && splitEntries.length > 0) {
        const splitArchive = archive;
        reporter.force(12, translate(locale, 'analyze.zipReady'), translate(locale, 'analyze.zipReadyDetail', {
          count: formatNumber(splitEntries.length, locale), size: formatBytes(source.size),
        }));
        await yieldToEventLoop();
        const readRange = (offset: number, length: number): Promise<Uint8Array> => source.read(offset, length);
        const splitResult = await inspectSplitApkArchive(splitArchive, name, source.size, {
          onProgress: (done, total, label) => reporter.report(
            12 + 8 * (total > 0 ? done / total : 1),
            translate(locale, 'analyze.zipReady'),
            label,
          ),
        });
        if (splitResult.apk && splitResult.baseEntry) {
          const apk = splitResult.apk;
          const baseEntry = splitResult.baseEntry;
          reporter.force(21, translate(locale, 'analyze.classesIndex'));
          await yieldToEventLoop();
          project = await buildApkProjectStreaming(name, apk, {
            size: source.size,
            readRange,
            loadSigning: () => loadSplitBaseSigning(splitArchive, baseEntry),
            loadResources: () => loadSplitBaseResources(splitArchive, baseEntry),
            report: (percent, label, detail) => reporter.report(percent, label, detail),
            forceReport: (percent, label, detail) => reporter.force(percent, label, detail),
            forceDecode: (percent, label, detail, decodeState) => reporter.forceDecode(percent, label, detail, decodeState),
          });
          project.formatLabel = `Split APK · ${apk.splits?.length ?? 0}`;
          project.readRange = readRange;
        }
      }
    }

    if (!project) {
      const rawReading = translate(locale, 'analyze.rawReading');
      reporter.report(15, rawReading, `${formatBytes(Math.min(source.size, RAW_READ_LIMIT))} / ${formatBytes(source.size)}`);
      const { bytes, truncated } = await readSourceBytes(source, reporter, 15, 88, rawReading, RAW_READ_LIMIT);
      await yieldToEventLoop();
      reporter.report(92, translate(locale, 'analyze.rawParsing'));
      const fullFile = !truncated && bytes.length === source.size;
      project = buildRawProject(name, bytes, fullFile ? sha256HexOfBytes(bytes) : undefined);
      project.size = source.size;
      if (truncated) {
        const sizeCard = project.cards.find((c) => c.label === translate(locale, 'analyze.card.size'));
        if (sizeCard) {
          sizeCard.value = formatBytes(source.size);
          sizeCard.hint = translate(locale, 'analyze.rawParsedHint', {
            bytes: formatNumber(source.size, locale), preview: formatBytes(bytes.length),
          });
        }
        project.warnings.push(translate(locale, 'analyze.warnRawTruncated', { size: formatBytes(bytes.length) }));
      }
    }
  } catch (e) {
    project = await fallbackRaw(name, source, (e as Error).message, reporter);
  }
  project.size = source.size;
  project.durationMs = Date.now() - started;
  reporter.force(100, translate(locale, 'analyze.completed'), `${formatBytes(source.size)} · ${project.formatLabel}`);
  return project;
}

/** Analyze in-memory bytes through the same streaming pipeline. */
export async function analyzeBytes(name: string, data: Uint8Array): Promise<Project> {
  return analyzeSource(name, memorySource(name, data));
}

export interface AnnotatedInsn {
  address: number;
  size: number;
  bytesHex: string;
  mnemonic: string;
  opStr: string;
  comment?: string;
  targetKey?: string;
  targetLabel?: string;
}

function toHexByte(b: number): string {
  return b.toString(16).padStart(2, '0');
}

/** Disassemble one ELF function and annotate call targets, RIP-relative operands and strings. */
export async function disassembleElfFunction(bytes: Uint8Array, elf: ElfInfo, fn: ElfFunction): Promise<AnnotatedInsn[]> {
  const fc = elfFunctionCode(bytes, elf, fn);
  if (!fc) return [];
  const raw = await disasm(fc.code, fc.address, fc.arch, 4000);
  const out: AnnotatedInsn[] = [];
  const isX86 = fc.arch === 'x86' || fc.arch === 'x86-64';
  const dataByAddr = new Map<number, string>();
  for (const d of elf.dataSymbols) if (!dataByAddr.has(d.value)) dataByAddr.set(d.value, d.name);
  const fnByAddr = elf.functionByAddr;

  for (const insn of raw) {
    let bytesHex = '';
    for (const b of insn.bytes) bytesHex += toHexByte(b) + ' ';
    const item: AnnotatedInsn = { address: insn.address, size: insn.size, bytesHex: bytesHex.trim(), mnemonic: insn.mnemonic, opStr: insn.opStr };
    const mn = insn.mnemonic;
    const isDirectBranch = /^(call|jmp|j[a-z]+|bl|b|b\.[a-z]+|cbz|cbnz|tbz|tbnz|blx|bx)$/.test(mn) || mn === 'callq';

    if (isDirectBranch) {
      const m = /^#?0x([0-9a-f]+)$/i.exec(insn.opStr);
      if (m) {
        let target = parseInt(m[1], 16);
        if (fc.arch === 'arm' || fc.arch === 'thumb') target &= ~1;
        const tf = fnByAddr.get(target);
        if (tf) {
          item.targetKey = tf.key;
          item.targetLabel = tf.name;
          item.comment = `; ${tf.name}`;
        }
      }
    }

    if (isX86) {
      // Direct call through RIP-relative slot (e.g. call qword ptr [rip + 0x2f9a]).
      const slot = /\[rip ([+-]) 0x([0-9a-f]+)\]/.exec(insn.opStr);
      if (slot) {
        const disp = parseInt(slot[2], 16) * (slot[1] === '-' ? -1 : 1);
        const target = insn.address + insn.size + disp;
        const sec = elfSectionForVaddr(elf, target);
        const off = elfVaddrToOffset(elf, target);
        if (/^(call|jmp|j[a-z]+)$/.test(mn)) {
          // GOT/PLT slot: try to read the pointer, then fall back to the slot's address.
          let pointed: number | null = null;
          if (off !== undefined) {
            const width = elf.bits === 64 ? 8 : 4;
            if (off + width <= bytes.length) {
              let v = 0;
              for (let i = 0; i < width; i++) v += bytes[off + i] * Math.pow(256, i);
              pointed = v;
            }
          }
          const pf = pointed !== null ? fnByAddr.get(pointed) : undefined;
          if (pf) { item.targetKey = pf.key; item.targetLabel = pf.name; item.comment = `; ${pf.name} (via ${sec?.name ?? 'GOT'})`; }
          else item.comment = `; [${sec?.name ?? 'mem'} 0x${target.toString(16)}]`;
        } else {
          let note = '';
          if (off !== undefined) {
            const s = readAsciiAtOffset(bytes, off, 72);
            if (s && s.length >= 2 && sec && /rodata|data|dynstr/.test(sec.name)) note = `"${s}${off + s.length < bytes.length && bytes[off + s.length] === 0 ? '' : '…'}"`;
            else if (s && s.length >= 2 && !/text/.test(sec?.name ?? '')) note = `"${s}"`;
          }
          const sym = dataByAddr.get(target);
          if (note) item.comment = `; ${note}`;
          else if (sym) item.comment = `; ${sym}`;
          else if (sec) item.comment = `; ${sec.name}+0x${(target - sec.addr).toString(16)}`;
        }
      }
    } else if (fc.arch === 'arm64') {
      if (mn === 'adrp') {
        const m = /^x\d+, #?0x([0-9a-f]+)$/i.exec(insn.opStr);
        if (m) {
          const page = parseInt(m[1], 16);
          const sec = elf.sections.find((s) => s.addr <= page && page < s.addr + s.size);
          if (sec) item.comment = `; ${sec.name}+0x${(page - sec.addr).toString(16)}`;
        }
      }
    }
    out.push(item);
  }
  return out;
}
