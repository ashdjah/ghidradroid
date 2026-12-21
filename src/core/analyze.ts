/**
 * Unified analysis pipeline: turns raw bytes into a Project model used by the UI.
 * Supports APK (multi-dex), standalone DEX, ELF (32/64-bit) and raw binary data.
 */

import {
  methodLabelFromRef, parseDex, parseFieldRef, scanDexRefs, shortClass,
  type DexClass, type DexFile, type DexMethod, type RawRef,
} from './dex';
import { inspectApkStreaming, type ApkInfo } from './apk';
import { openZip, type ZipArchive } from './zip';
import {
  createProgress, memorySource, readExactAt,
  type ByteSource, type ProgressFn, type ProgressReporter,
} from './source';
import type { ManifestInfo } from './axml';
import { scanFile, type ScanReport } from './scan';
import { disasm } from './capstone';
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
  elf?: ElfInfo;
  dexes: DexFile[];
  methods: Map<string, MethodInfo>;
  classes: ClassGroup[];
  strings: ProjectString[];
  sections: SectionItem[];
  xrefs: XrefIndex;
  /** Original heuristic malware-indicator scan (not an antivirus engine). */
  scan: ScanReport;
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

const MAX_PROJECT_STRINGS = 400_000;
const RAW_READ_LIMIT = 48 * 1024 * 1024;
const MAX_WHOLE_FILE = 192 * 1024 * 1024;
const MAX_XREF_SCAN_METHODS = 150_000;
const MAX_XREF_ENTRIES = 600_000;
const XREF_CHUNK_METHODS = 1_500;
type XrefLabelCache = Map<string, string>;

function stripDir(name: string): string {
  return name.replace(/^.*[\\/]/, '');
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

function buildDexProject(name: string, bytes: Uint8Array, dex: DexFile): Project {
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
  if (dropped > 0) warnings.push(`Dize havuzu sınırı: ${dropped.toLocaleString('en-US')} benzersiz dize atlandı`);
  for (const s of strings) s.xrefs = xrefs.stringUses.get(s.text)?.length ?? 0;
  const sections: SectionItem[] = dex.sections.map((s) => ({
    name: s.name, offset: s.offset, size: s.size, kind: dexSectionKind(s.name),
  }));
  const fieldCount = dex.classes.reduce((n, c) => n + c.staticFields.length + c.instanceFields.length, 0);
  const h = dex.header;
  const scan = scanFile({ format: 'dex', size: bytes.length, dexes: [dex], strings, xrefs });
  const project: Project = {
    id: `dex-${Date.now()}`,
    name,
    format: 'dex',
    formatLabel: `DEX v${h.version}`,
    size: bytes.length,
    bytes,
    arch: 'Dalvik bytecode',
    cards: [
      { label: 'Format', value: `DEX ${h.version}`, hint: `header ${h.headerSize} B` },
      { label: 'Size', value: formatBytes(bytes.length), hint: `${bytes.length.toLocaleString('en-US')} bytes` },
      { label: 'Classes', value: String(dex.classes.length), hint: `${dex.types.length} types` },
      { label: 'Methods', value: String(dex.methods.length), hint: `${dex.methodRefs.length} method refs` },
      { label: 'Fields', value: String(fieldCount), hint: `${dex.fieldRefs.length} field refs` },
      { label: 'Strings', value: String(dex.strings.length), hint: 'string_ids' },
      { label: 'Protos', value: String(dex.protos.length), hint: 'proto_ids' },
      { label: 'Checksum', value: `0x${(h.checksum >>> 0).toString(16).padStart(8, '0')}`, hint: 'Adler-32' },
    ],
    dexes: [dex],
    methods,
    classes,
    strings,
    sections,
    xrefs,
    scan,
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
  report: (percent: number, label: string, detail?: string) => void;
  forceReport: (percent: number, label: string, detail?: string) => void;
}

async function buildApkProjectStreaming(name: string, apk: ApkInfo, opts: BuildApkOptions): Promise<Project> {
  const classes: ClassGroup[] = [];
  const methods = new Map<string, MethodInfo>();
  const seenClasses = new Set<string>();
  const seenMethods = new Set<string>();
  const totalClasses = apk.dexes.reduce((n, d) => n + d.classes.length, 0);
  let processedClasses = 0;
  let lastYield = Date.now();
  opts.report(81, 'Sınıflar ve metinler dizinleniyor', `${totalClasses.toLocaleString('en-US')} sınıf`);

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
        opts.report(81 + 7 * fraction, 'Sınıflar ve metinler dizinleniyor',
          `${processedClasses.toLocaleString('en-US')} / ${totalClasses.toLocaleString('en-US')} sınıf`);
        if (Date.now() - lastYield > 40) {
          await yieldToEventLoop();
          lastYield = Date.now();
        }
      }
    }
  }

  opts.report(88, 'Metinler dizinleniyor', `${apk.dexes.length} DEX`);
  await yieldToEventLoop();
  const { strings, dropped } = dexStringsLimited(apk.dexes, false, MAX_PROJECT_STRINGS);
  const warnings = [...apk.warnings, ...(apk.manifest?.warnings ?? [])];
  if (dropped > 0) {
    warnings.push(`Dize havuzu sınırı: ${dropped.toLocaleString('en-US')} benzersiz dize atlandı (ilk ${MAX_PROJECT_STRINGS.toLocaleString('en-US')} tutuldu)`);
  }

  // Xref scan is chunked so the progress bar paints and the WebView stays responsive.
  const totalMethodsAll = apk.dexes.reduce((n, d) => n + d.methods.length, 0);
  const scanCapMethods = Math.min(totalMethodsAll, MAX_XREF_SCAN_METHODS);
  const xrefEntries: XrefEntry[] = [];
  const xrefLabels: XrefLabelCache = new Map();
  let scannedMethods = 0;
  let scanLimited = false;
  const reportScan = (): void => {
    opts.report(90 + 9 * Math.min(1, scannedMethods / Math.max(1, scanCapMethods)), 'Çapraz başvurular taranıyor',
      `${xrefEntries.length.toLocaleString('tr-TR')} başvuru · ${scannedMethods.toLocaleString('tr-TR')} metot`);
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
    warnings.push(`Çapraz başvuru taraması büyük dosya için sınırlandı (${xrefEntries.length.toLocaleString('tr-TR')} başvuru, ${scannedMethods.toLocaleString('tr-TR')}/${totalMethodsAll.toLocaleString('tr-TR')} metot)`);
  }
  const xrefs = makeXrefIndex(xrefEntries);
  opts.report(99, 'Dizin hazırlanıyor');
  await yieldToEventLoop();
  for (const s of strings) s.xrefs = xrefs.stringUses.get(s.text)?.length ?? 0;

  opts.forceReport(99, 'Güvenlik taraması', 'Sezgisel göstergeler denetleniyor');
  await yieldToEventLoop();
  const scan = scanFile({
    format: 'apk',
    size: opts.size,
    ...(apk.manifest ? { manifest: apk.manifest } : {}),
    apk,
    dexes: apk.dexes,
    strings,
    xrefs,
  });

  const multiDex = apk.dexes.length > 1;
  const sections: SectionItem[] = [];
  for (const dex of apk.dexes) {
    for (const s of dex.sections) {
      sections.push({
        name: multiDex ? `${dex.name} · ${s.name}` : s.name, offset: s.offset, size: s.size, kind: dexSectionKind(s.name),
      });
    }
  }
  const m = apk.manifest;
  const methodCount = methods.size;
  const abis = [...new Set(apk.nativeLibs.map((l) => l.abi))];
  const cards: OverviewCard[] = [
    { label: 'Application', value: m?.appLabel || m?.packageName || name, hint: m?.packageName },
    { label: 'Version', value: m?.versionName ? `${m.versionName}${m.versionCode !== undefined ? ` (${m.versionCode})` : ''}` : '—', hint: 'versionName (versionCode)' },
    { label: 'Size', value: formatBytes(opts.size), hint: `${apk.entries.length} ZIP entries` },
    { label: 'SDK', value: m ? `${m.minSdk ?? '?'} → ${m.targetSdk ?? '?'}` : '—', hint: 'minSdk → targetSdk' },
    { label: 'DEX files', value: String(apk.dexes.length), hint: apk.dexNames.join(', ') || 'none' },
    { label: 'Classes', value: String(classes.length), hint: `${methodCount} methods` },
    { label: 'Strings', value: String(strings.length), hint: 'DEX string pool' },
    { label: 'Native libs', value: String(apk.nativeLibs.length), hint: abis.length ? abis.join(', ') : 'none' },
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
  const hardening = [sec.nx === false ? 'no NX' : 'NX', sec.canary ? 'Canary' : 'no Canary', sec.relro === 'none' ? 'no RELRO' : `${sec.relro} RELRO`, sec.pie === true ? 'PIE' : sec.pie === false ? 'no PIE' : 'DSO'].join(' · ');
  const cards: OverviewCard[] = [
    { label: 'Format', value: elf.typeLabel, hint: `${elf.endian}-endian ELF${elf.bits}` },
    { label: 'Architecture', value: `${elf.machineLabel} · ${elf.bits}-bit`, hint: `e_machine ${elf.machine}` },
    { label: 'Entry point', value: `0x${elf.entry.toString(16)}`, hint: elf.entry ? 'e_entry' : 'none (shared object)' },
    { label: 'Size', value: formatBytes(bytes.length), hint: `${elf.sections.length} sections · ${elf.segments.length} segments` },
    { label: 'Functions', value: String(elf.functions.length), hint: `${exported} exported` },
    { label: 'Imports', value: String(elf.imports.length), hint: elf.needed.length ? elf.needed.join(', ') : 'undefined symbols' },
    { label: 'Strings', value: String(strings.length), hint: 'allocated sections' },
    { label: 'Hardening', value: hardening, hint: elf.hasSymtab ? 'not stripped' : 'stripped' },
  ];
  const scan = scanFile({ format: 'elf', size: bytes.length, elf, dexes: [], strings });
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

function buildRawProject(name: string, bytes: Uint8Array): Project {
  const strings = rawStrings(bytes);
  const entropy = shannonEntropy(bytes);
  const ratio = printableRatio(bytes);
  const guess = bytes.length === 0 ? 'empty' : ratio > 0.9 ? 'text' : bytes.every((b) => b === 0) ? 'zero-filled' : 'binary';
  const cards: OverviewCard[] = [
    { label: 'Format', value: 'Raw data', hint: `looks like ${guess}` },
    { label: 'Size', value: formatBytes(bytes.length), hint: `${bytes.length.toLocaleString('en-US')} bytes` },
    { label: 'Entropy', value: `${entropy.toFixed(2)} bits/byte`, hint: entropy > 7.2 ? 'packed or encrypted?' : entropy > 5 ? 'mixed / code' : 'low (text or sparse)' },
    { label: 'Strings', value: String(strings.length), hint: 'ASCII, length ≥ 4' },
  ];
  const scan = scanFile({ format: 'raw', size: bytes.length, dexes: [], strings, entropy });
  return {
    id: `raw-${Date.now()}`,
    name,
    format: 'raw',
    formatLabel: 'Raw data',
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
  let prefix: Uint8Array = new Uint8Array(0);
  let note = message;
  try {
    const len = Math.min(source.size, 8 * 1024 * 1024);
    if (len > 0) prefix = await readExactAt(source, 0, len);
  } catch (readErr) {
    prefix = new Uint8Array(0);
    note = `${message}; raw read failed: ${(readErr as Error).message}`;
  }
  reporter.report(96, 'Ham veri olarak gösteriliyor', note);
  const raw = buildRawProject(name, prefix);
  raw.size = source.size;
  const sizeCard = raw.cards.find((c) => c.label === 'Size');
  if (sizeCard) {
    sizeCard.value = formatBytes(source.size);
    sizeCard.hint = `${source.size.toLocaleString('en-US')} bytes · önizleme ${formatBytes(prefix.length)}`;
  }
  raw.warnings.push(`Analysis failed (${message}); showing raw data`);
  return raw;
}

/**
 * Analyze any supported file through a chunked ByteSource (Android bridge,
 * browser File or in-memory sample). Progress is determinate and monotonic.
 */
export async function analyzeSource(name: string, source: ByteSource, onProgress?: ProgressFn): Promise<Project> {
  const started = Date.now();
  const reporter = createProgress(onProgress);
  reporter.force(0, 'Dosya okunuyor', `${formatBytes(source.size)} · ${source.name}`);
  let project: Project | null = null;
  try {
    const headLen = Math.min(112, Math.max(0, source.size));
    const head = headLen > 0 ? await readExactAt(source, 0, headLen) : new Uint8Array(0);
    const isDex = head.length >= 8 && head[0] === 0x64 && head[1] === 0x65 && head[2] === 0x78 && head[3] === 0x0a;
    const isElf = head.length >= 4 && head[0] === 0x7f && head[1] === 0x45 && head[2] === 0x4c && head[3] === 0x46;
    const isZipMagic = head.length >= 4 && head[0] === 0x50 && head[1] === 0x4b
      && (head[2] === 0x03 || head[2] === 0x05 || head[2] === 0x07);

    if (isDex) {
      if (source.size > MAX_WHOLE_FILE) throw new Error(`DEX dosyası çok büyük (${formatBytes(source.size)})`);
      reporter.report(2, 'DEX okunuyor', formatBytes(source.size));
      const { bytes } = await readSourceBytes(source, reporter, 2, 70, 'DEX okunuyor');
      reporter.force(76, 'DEX çözümleniyor', stripDir(name));
      await yieldToEventLoop();
      project = buildDexProject(name, bytes, parseDex(bytes, stripDir(name), 0));
    } else if (isElf) {
      if (source.size > MAX_WHOLE_FILE) throw new Error(`ELF dosyası çok büyük (${formatBytes(source.size)})`);
      reporter.report(2, 'ELF okunuyor', formatBytes(source.size));
      const { bytes } = await readSourceBytes(source, reporter, 2, 70, 'ELF okunuyor');
      reporter.force(76, 'ELF çözümleniyor', stripDir(name));
      await yieldToEventLoop();
      project = await buildElfProject(name, bytes);
    } else if (isZipMagic) {
      // Open the ZIP directory once; if it is not an APK, fall through to raw.
      reporter.report(2, 'ZIP dizini okunuyor');
      let archive: ZipArchive | null = null;
      try {
        archive = await openZip(source, {
          maxEntries: 20000,
          onDirectoryProgress: (done, total) => reporter.report(
            2 + 8 * (total > 0 ? done / total : 1),
            'ZIP dizini okunuyor',
            `${formatBytes(done)} / ${formatBytes(total)}`,
          ),
        });
      } catch (zipErr) {
        // A corrupt or unreadable ZIP is handled as raw data below.
        archive = null;
        reporter.report(8, 'ZIP dizini okunamadı', (zipErr as Error).message);
      }
      const isApk = archive !== null
        && archive.entries.some((e) => e.name === 'AndroidManifest.xml' || /^classes\d*\.dex$/.test(e.name));
      if (isApk && archive) {
        reporter.force(12, 'ZIP dizini hazır', `${archive.entries.length} giriş · ${formatBytes(source.size)}`);
        await yieldToEventLoop();
        const readRange = (offset: number, length: number): Promise<Uint8Array> => source.read(offset, length);
        const apk = await inspectApkStreaming(source, name, {
          archive,
          startPercent: 12,
          endPercent: 80,
          onProgress: (percent, label, detail) => reporter.report(percent, label, detail),
        });
        reporter.force(81, 'Sınıflar ve metinler dizinleniyor');
        await yieldToEventLoop();
        project = await buildApkProjectStreaming(name, apk, {
          size: source.size,
          readRange,
          report: (percent, label, detail) => reporter.report(percent, label, detail),
          forceReport: (percent, label, detail) => reporter.force(percent, label, detail),
        });
        project.readRange = readRange;
      }
    }

    if (!project) {
      reporter.report(15, 'Ham veri okunuyor', `${formatBytes(Math.min(source.size, RAW_READ_LIMIT))} / ${formatBytes(source.size)}`);
      const { bytes, truncated } = await readSourceBytes(source, reporter, 15, 88, 'Ham veri okunuyor', RAW_READ_LIMIT);
      await yieldToEventLoop();
      reporter.report(92, 'Ham veri çözümleniyor');
      project = buildRawProject(name, bytes);
      project.size = source.size;
      if (truncated) {
        const sizeCard = project.cards.find((c) => c.label === 'Size');
        if (sizeCard) {
          sizeCard.value = formatBytes(source.size);
          sizeCard.hint = `${source.size.toLocaleString('en-US')} bytes · ilk ${formatBytes(bytes.length)} çözümlendi`;
        }
        project.warnings.push(`Dosya büyük; yalnızca ilk ${formatBytes(bytes.length)} çözümlendi`);
      }
    }
  } catch (e) {
    project = await fallbackRaw(name, source, (e as Error).message, reporter);
  }
  project.size = source.size;
  project.durationMs = Date.now() - started;
  reporter.force(100, 'Tamamlandı', `${formatBytes(source.size)} · ${project.formatLabel}`);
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
