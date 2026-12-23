/**
 * resources.arsc table browser reader.
 *
 * `parseArsc` in `axml.ts` only maps resource ids to the best label string for
 * manifest resolution. This parser walks every package, type, configuration and
 * entry instead so the workbench can show the resource table. It follows the
 * public Android resource file format and never throws on malformed input:
 * partial results plus warnings are returned instead.
 */

import { Reader } from './bytes';
import { parseStringPool } from './axml';

const RES_STRING_POOL_TYPE = 0x0001;
const RES_TABLE_TYPE = 0x0002;
const RES_TABLE_PACKAGE_TYPE = 0x0200;
const RES_TABLE_TYPE_TYPE = 0x0201;
const RES_TABLE_TYPE_SPEC_TYPE = 0x0202;

const FLAG_SPARSE = 0x01;
const FLAG_OFFSET16 = 0x02;
const FLAG_COMPLEX = 0x0001;

const MAX_WARNINGS = 20;

export type ResourceValueKind = 'string' | 'reference' | 'int' | 'bool' | 'color' | 'float' | 'other';

export interface ResourceEntry {
  id: number;
  packageName: string;
  type: string;
  name: string;
  config: string;
  value: string;
  kind: ResourceValueKind;
}

export interface ResourcePackageInfo {
  id: number;
  name: string;
  types: { name: string; entryCount: number }[];
  configCount: number;
}

export interface ResourceTableReport {
  packages: ResourcePackageInfo[];
  entries: ResourceEntry[];
  totalEntries: number;
  truncated: boolean;
  warnings: string[];
}

function addWarning(report: ResourceTableReport, message: string): void {
  if (report.warnings.length < MAX_WARNINGS) report.warnings.push(message);
  else if (report.warnings.length === MAX_WARNINGS) report.warnings.push('Further warnings omitted');
}

function hex(n: number): string {
  return (n >>> 0).toString(16);
}

/** Unpacks a two-byte language/region code; packed three-letter codes set the high bit. */
function decodeCode(first: number, second: number, base: number): string {
  if (first === 0) return '';
  if ((first & 0x80) !== 0) {
    const c0 = base + ((first & 0x7c) >> 2);
    const c1 = base + (((second & 0xe0) >> 5) | ((first & 0x03) << 3));
    const c2 = base + (second & 0x1f);
    return String.fromCharCode(c0, c1, c2);
  }
  if (second === 0) return String.fromCharCode(first);
  return String.fromCharCode(first, second);
}

const DENSITY_NAMES: Record<number, string> = {
  0: '',
  120: 'ldpi',
  160: 'mdpi',
  213: 'tvdpi',
  240: 'hdpi',
  320: 'xhdpi',
  480: 'xxhdpi',
  640: 'xxxhdpi',
  0xfffe: 'anydpi',
  0xffff: 'nodpi',
};

function densityLabel(density: number): string {
  if (density === 0) return '';
  return DENSITY_NAMES[density] ?? `${density}dpi`;
}

/** Builds a short deterministic label for a ResTable_config (e.g. `tr-rTR-xhdpi-v34`). */
function configLabel(r: Reader, cfgStart: number, cfgSize: number): string {
  if (cfgSize < 8) return 'default';
  const u16 = (rel: number): number => (rel + 2 <= cfgSize ? r.u16At(cfgStart + rel) : 0);
  const u8 = (rel: number): number => (rel < cfgSize ? r.u8At(cfgStart + rel) : 0);
  const parts: string[] = [];
  const mcc = u16(4);
  const mnc = u16(6);
  if (mcc !== 0) parts.push(`mcc${mcc}`);
  if (mnc !== 0) parts.push(`mnc${mnc}`);
  if (cfgSize >= 12) {
    const lang = decodeCode(u8(8), u8(9), 0x61);
    const country = decodeCode(u8(10), u8(11), 0x30);
    if (lang !== '') parts.push(country !== '' ? `${lang}-r${country}` : lang);
    else if (country !== '') parts.push(`r${country}`);
  }
  if (cfgSize >= 16) {
    const orientation = u8(12);
    if (orientation === 1) parts.push('port');
    else if (orientation === 2) parts.push('land');
    else if (orientation === 3) parts.push('square');
    const density = densityLabel(u16(14));
    if (density !== '') parts.push(density);
  }
  if (cfgSize >= 28) {
    const sdk = u16(24);
    if (sdk !== 0) parts.push(`v${sdk}`);
  }
  return parts.length > 0 ? parts.join('-') : 'default';
}

function floatFromBits(bits: number): string {
  const view = new DataView(new ArrayBuffer(4));
  view.setUint32(0, bits >>> 0, true);
  const f = view.getFloat32(0, true);
  if (Number.isNaN(f)) return 'NaN';
  if (!Number.isFinite(f)) return f > 0 ? 'Infinity' : '-Infinity';
  return String(f);
}

function decodeValue(dataType: number, data: number, globalPool: string[]): { value: string; kind: ResourceValueKind } {
  const u = data >>> 0;
  switch (dataType) {
    case 0x00: return { value: u === 1 ? 'empty' : 'null', kind: 'other' };
    case 0x01: return { value: u === 0 ? '@null' : `@0x${hex(u)}`, kind: 'reference' };
    case 0x02: return { value: `?0x${hex(u)}`, kind: 'other' };
    case 0x03: return { value: globalPool[u] ?? '', kind: 'string' };
    case 0x04: return { value: floatFromBits(u), kind: 'float' };
    case 0x05: return { value: `dimension 0x${hex(u)}`, kind: 'other' };
    case 0x06: return { value: `fraction 0x${hex(u)}`, kind: 'other' };
    case 0x07: return { value: u === 0 ? '@null' : `@0x${hex(u)}`, kind: 'reference' };
    case 0x08: return { value: `?0x${hex(u)}`, kind: 'reference' };
    case 0x10: return { value: String(u | 0), kind: 'int' };
    case 0x11: return { value: `0x${hex(u)}`, kind: 'int' };
    case 0x12: return { value: u !== 0 ? 'true' : 'false', kind: 'bool' };
    case 0x1c: return { value: `#${hex(u).padStart(8, '0')}`, kind: 'color' };
    case 0x1d: return { value: `#${hex(u & 0xffffff).padStart(6, '0')}`, kind: 'color' };
    case 0x1e: return { value: `#${hex(u & 0xffff).padStart(4, '0')}`, kind: 'color' };
    case 0x1f: return { value: `#${hex(u & 0xfff).padStart(3, '0')}`, kind: 'color' };
    default: return { value: `type 0x${dataType.toString(16).padStart(2, '0')} data 0x${hex(u)}`, kind: 'other' };
  }
}

interface PackageState {
  report: ResourceTableReport;
  cap: number;
  packageName: string;
  packageId: number;
  typeIdOffset: number;
  typePool: string[];
  keyPool: string[];
  typeNames: Map<number, { name: string; entryCount: number }>;
  configs: Set<string>;
  /** True while parsing may continue; false once the entry cap stopped the scan. */
  running: boolean;
}

function typeNameOf(state: PackageState, typeId: number): string {
  return state.typePool[typeId - 1] ?? `type${typeId}`;
}

function noteType(state: PackageState, typeId: number, entryCount: number): string {
  const name = typeNameOf(state, typeId);
  const existing = state.typeNames.get(typeId);
  if (existing) {
    existing.entryCount = Math.max(existing.entryCount, entryCount);
    return existing.name;
  }
  state.typeNames.set(typeId, { name, entryCount });
  return name;
}

function readTypeChunk(
  r: Reader,
  state: PackageState,
  pos: number,
  chunkEnd: number,
  headerSize: number,
  globalPool: string[],
): void {
  if (headerSize < 20 || pos + 24 > chunkEnd) {
    addWarning(state.report, `Type chunk header at 0x${hex(pos)} is too small`);
    return;
  }
  const typeId = r.u8At(pos + 8);
  const flags = r.u8At(pos + 9);
  const entryCount = r.u32At(pos + 12);
  const entriesStart = r.u32At(pos + 16);
  const cfgSize = r.u32At(pos + 20);
  const cfgStart = pos + 20;
  const cfgBound = Math.min(chunkEnd, cfgStart + Math.min(cfgSize, chunkEnd - cfgStart));
  const label = configLabel(r, cfgStart, Math.max(0, cfgBound - cfgStart));
  state.configs.add(label);
  const typeName = noteType(state, typeId, entryCount);

  const offsetsBase = pos + headerSize;
  const entriesBase = pos + entriesStart;
  const offsetsBytes = Math.max(0, Math.min(entriesStart, chunkEnd - pos) - headerSize);
  if (entriesBase > chunkEnd || entriesStart < headerSize) {
    addWarning(state.report, `Type chunk ${typeName} at 0x${hex(pos)} has no valid entry data`);
    return;
  }

  const pushEntry = (entryIdx: number, relOff: number): void => {
    if (!state.running) return;
    const ep = entriesBase + relOff;
    if (relOff < 0 || ep + 8 > chunkEnd) return;
    const eSize = r.u16At(ep);
    const eFlags = r.u16At(ep + 2);
    const keyIndex = r.u32At(ep + 4);
    const keyName = state.keyPool[keyIndex] ?? `key${keyIndex}`;
    let value: string;
    let kind: ResourceValueKind;
    if ((eFlags & FLAG_COMPLEX) !== 0) {
      const count = eSize >= 16 && ep + 16 <= chunkEnd ? r.u32At(ep + 12) : 0;
      value = `bag (${count} item${count === 1 ? '' : 's'})`;
      kind = 'other';
    } else {
      if (eSize < 8 || ep + eSize + 8 > chunkEnd) return;
      const vp = ep + eSize;
      const dataType = r.u8At(vp + 3);
      const data = r.u32At(vp + 4);
      const decoded = decodeValue(dataType, data, globalPool);
      value = decoded.value;
      kind = decoded.kind;
    }
    if (state.report.entries.length >= state.cap) {
      state.report.truncated = true;
      addWarning(state.report, `Entry limit reached (${state.cap}); the resource table is truncated`);
      state.running = false;
      return;
    }
    const id = (((state.packageId & 0xff) << 24)
      | (((typeId + state.typeIdOffset) & 0xff) << 16)
      | (entryIdx & 0xffff)) >>> 0;
    state.report.entries.push({
      id,
      packageName: state.packageName,
      type: typeName,
      name: keyName,
      config: label,
      value,
      kind,
    });
    state.report.totalEntries += 1;
  };

  if ((flags & FLAG_SPARSE) !== 0) {
    const count = Math.min(entryCount, Math.floor(offsetsBytes / 4));
    for (let i = 0; i < count && state.running; i++) {
      const p = offsetsBase + i * 4;
      const entryIdx = r.u16At(p);
      const off = r.u16At(p + 2) * 4;
      pushEntry(entryIdx, off);
    }
  } else if ((flags & FLAG_OFFSET16) !== 0) {
    const count = Math.min(entryCount, Math.floor(offsetsBytes / 2));
    for (let i = 0; i < count && state.running; i++) {
      const off = r.u16At(offsetsBase + i * 2);
      if (off !== 0xffff) pushEntry(i, off * 4);
    }
  } else {
    const count = Math.min(entryCount, Math.floor(offsetsBytes / 4));
    for (let i = 0; i < count && state.running; i++) {
      const off = r.u32At(offsetsBase + i * 4);
      if (off !== 0xffffffff) pushEntry(i, off);
    }
  }
}

function readPackage(
  bytes: Uint8Array,
  r: Reader,
  pkgStart: number,
  pkgEnd: number,
  globalPool: string[],
  report: ResourceTableReport,
  cap: number,
): boolean {
  const headerSize = r.u16At(pkgStart + 2);
  if (headerSize < 284 || pkgStart + 284 > pkgEnd) {
    addWarning(report, `Package header at 0x${hex(pkgStart)} is too small`);
    return true;
  }
  const pkgId = r.u32At(pkgStart + 8);
  let name = '';
  for (let i = 0; i < 128; i++) {
    const p = pkgStart + 12 + i * 2;
    if (p + 2 > pkgEnd) break;
    const cu = r.u16At(p);
    if (cu === 0) break;
    name += String.fromCharCode(cu);
  }
  const typeStringsOff = r.u32At(pkgStart + 268);
  const keyStringsOff = r.u32At(pkgStart + 276);
  const typeIdOffset = headerSize >= 288 && pkgStart + 288 <= pkgEnd ? r.u32At(pkgStart + 284) : 0;

  const readPool = (rel: number, what: string): string[] => {
    if (rel === 0) return [];
    const at = pkgStart + rel;
    if (at + 8 > pkgEnd || r.u16At(at) !== RES_STRING_POOL_TYPE) {
      addWarning(report, `Package ${name || `0x${hex(pkgId)}`}: ${what} string pool is missing or invalid`);
      return [];
    }
    return parseStringPool(bytes, at);
  };

  const state: PackageState = {
    report,
    cap,
    packageName: name,
    packageId: pkgId,
    typeIdOffset,
    typePool: readPool(typeStringsOff, 'type'),
    keyPool: readPool(keyStringsOff, 'key'),
    typeNames: new Map(),
    configs: new Set(),
    running: true,
  };

  let pos = pkgStart + headerSize;
  while (pos + 8 <= pkgEnd) {
    const type = r.u16At(pos);
    const cHeaderSize = r.u16At(pos + 2);
    const cSize = r.u32At(pos + 4);
    if (cSize < 8 || cHeaderSize < 8 || cHeaderSize > cSize) {
      addWarning(report, `Invalid chunk header in package ${name || `0x${hex(pkgId)}`} at 0x${hex(pos)}`);
      break;
    }
    const declaredEnd = pos + cSize;
    const chunkEnd = Math.min(pkgEnd, declaredEnd);
    if (declaredEnd > pkgEnd) {
      addWarning(report, `Chunk at 0x${hex(pos)} runs past the end of package ${name || `0x${hex(pkgId)}`}`);
    }
    if (type === RES_TABLE_TYPE_SPEC_TYPE) {
      if (pos + 16 <= chunkEnd) {
        const id = r.u8At(pos + 8);
        const entryCount = r.u32At(pos + 12);
        noteType(state, id, entryCount);
      }
    } else if (type === RES_TABLE_TYPE_TYPE) {
      readTypeChunk(r, state, pos, chunkEnd, cHeaderSize, globalPool);
      if (!state.running) break;
    }
    if (declaredEnd <= pos) {
      addWarning(report, `Zero-length chunk at 0x${hex(pos)}`);
      break;
    }
    pos = declaredEnd;
  }

  report.packages.push({
    id: pkgId,
    name,
    types: [...state.typeNames.entries()].sort((a, b) => a[0] - b[0]).map(([, t]) => t),
    configCount: state.configs.size,
  });
  return state.running;
}

export function parseResourceTable(bytes: Uint8Array, maxEntries = 50000): ResourceTableReport {
  const report: ResourceTableReport = {
    packages: [],
    entries: [],
    totalEntries: 0,
    truncated: false,
    warnings: [],
  };
  const cap = Number.isFinite(maxEntries) ? Math.max(0, Math.floor(maxEntries)) : 50000;
  try {
    if (!(bytes instanceof Uint8Array) || bytes.length < 12) {
      addWarning(report, 'Resource table is empty or too short');
      return report;
    }
    const r = new Reader(bytes);
    const tableType = r.u16At(0);
    if (tableType !== RES_TABLE_TYPE) {
      addWarning(report, `Not a resource table (chunk type 0x${hex(tableType)})`);
      return report;
    }
    const tableHeaderSize = r.u16At(2);
    const tableSize = r.u32At(4);
    if (tableHeaderSize < 12 || tableHeaderSize > bytes.length) {
      addWarning(report, `Invalid resource table header size (${tableHeaderSize})`);
      return report;
    }
    if (tableSize < tableHeaderSize) {
      addWarning(report, `Invalid resource table size (${tableSize})`);
      return report;
    }
    if (tableSize > bytes.length) {
      addWarning(report, `Resource table size (${tableSize}) exceeds the ${bytes.length}-byte buffer`);
    }
    const tableEnd = Math.min(bytes.length, tableSize);
    let pos = tableHeaderSize;
    let globalPool: string[] = [];
    let sawGlobalPool = false;
    while (pos + 8 <= tableEnd) {
      const type = r.u16At(pos);
      const headerSize = r.u16At(pos + 2);
      const size = r.u32At(pos + 4);
      if (size < 8 || headerSize < 8 || headerSize > size) {
        addWarning(report, `Invalid chunk header at offset 0x${hex(pos)}`);
        break;
      }
      const declaredEnd = pos + size;
      const chunkEnd = Math.min(tableEnd, declaredEnd);
      if (declaredEnd > tableEnd) {
        addWarning(report, `Chunk at 0x${hex(pos)} is truncated (${size} bytes declared)`);
      }
      if (type === RES_STRING_POOL_TYPE && !sawGlobalPool) {
        globalPool = parseStringPool(bytes, pos);
        sawGlobalPool = true;
      } else if (type === RES_TABLE_PACKAGE_TYPE) {
        const keepGoing = readPackage(bytes, r, pos, chunkEnd, globalPool, report, cap);
        if (!keepGoing) break;
      }
      if (declaredEnd <= pos) {
        addWarning(report, `Zero-length chunk at offset 0x${hex(pos)}`);
        break;
      }
      pos = declaredEnd;
    }
    if (!sawGlobalPool) addWarning(report, 'Resource table has no global string pool');
    if (report.packages.length === 0) addWarning(report, 'Resource table contains no packages');
    return report;
  } catch (e) {
    addWarning(report, `Resource table parse error: ${(e as Error).message}`);
    return report;
  }
}
