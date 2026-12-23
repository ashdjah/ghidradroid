/**
 * Android binary XML (AXML) and resources.arsc reader.
 * Based on the public Android resource file format.
 */

import { Reader } from './bytes';
import { analyzeManifestLines, type ManifestAuditFinding } from './manifest-audit';

const RES_STRING_POOL_TYPE = 0x0001;
const RES_TABLE_TYPE = 0x0002;
const RES_XML_TYPE = 0x0003;
const RES_XML_RESOURCE_MAP_TYPE = 0x0180;
const RES_XML_START_ELEMENT_TYPE = 0x0102;
const RES_XML_END_ELEMENT_TYPE = 0x0103;
const RES_TABLE_PACKAGE_TYPE = 0x0200;
const RES_TABLE_TYPE_TYPE = 0x0201;

export const ANDROID_NS = 'http://schemas.android.com/apk/res/android';

export interface AxmlAttribute {
  ns: string;
  name: string;
  value: string;
  raw?: string;
  resId?: number;
  dataType: number;
  data: number;
}

export interface AxmlNode {
  name: string;
  attrs: AxmlAttribute[];
  children: AxmlNode[];
}

export interface ManifestComponent {
  kind: 'activity' | 'activity-alias' | 'service' | 'receiver' | 'provider';
  name: string;
  exported: boolean | null;
  enabled: boolean | null;
  intentActions: string[];
  isLauncher: boolean;
}

export interface ManifestInfo {
  packageName?: string;
  versionName?: string;
  versionCode?: number;
  compileSdk?: string;
  minSdk?: number;
  targetSdk?: number;
  appLabel?: string;
  appLabelRaw?: string;
  appIcon?: string;
  debuggable?: boolean;
  allowBackup?: boolean;
  usesCleartextTraffic?: boolean;
  permissions: string[];
  features: string[];
  components: ManifestComponent[];
  mainActivity?: string;
  usesLibraries: string[];
  /** Manifest `split` attribute value when this APK is a split APK. */
  splitName?: string;
  rawXml: string;
  /** Serious security-relevant declarations located by line in rawXml. */
  lineFindings?: ManifestAuditFinding[];
  warnings: string[];
}

function readUtf8Len(u8: Uint8Array, pos: number): { len: number; next: number } {
  let b = u8[pos] ?? 0;
  if (b & 0x80) {
    const b2 = u8[pos + 1] ?? 0;
    return { len: ((b & 0x7f) << 8) | b2, next: pos + 2 };
  }
  return { len: b, next: pos + 1 };
}

function decodeUtf8String(u8: Uint8Array, off: number): string {
  const charLen = readUtf8Len(u8, off);
  const byteLen = readUtf8Len(u8, charLen.next);
  let p = byteLen.next;
  const end = Math.min(u8.length, p + byteLen.len);
  let out = '';
  while (p < end) {
    const a = u8[p++];
    if (a < 0x80) {
      out += String.fromCharCode(a);
    } else if ((a & 0xe0) === 0xc0) {
      const b = u8[p++] ?? 0;
      out += String.fromCharCode(((a & 0x1f) << 6) | (b & 0x3f));
    } else if ((a & 0xf0) === 0xe0) {
      const b = u8[p++] ?? 0;
      const c = u8[p++] ?? 0;
      out += String.fromCharCode(((a & 0x0f) << 12) | ((b & 0x3f) << 6) | (c & 0x3f));
    } else if ((a & 0xf8) === 0xf0) {
      const b = u8[p++] ?? 0;
      const c = u8[p++] ?? 0;
      const d = u8[p++] ?? 0;
      let cp = ((a & 0x07) << 18) | ((b & 0x3f) << 12) | ((c & 0x3f) << 6) | (d & 0x3f);
      cp -= 0x10000;
      out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
    }
  }
  return out;
}

function decodeUtf16String(u8: Uint8Array, off: number): string {
  let len = (u8[off] ?? 0) | ((u8[off + 1] ?? 0) << 8);
  let p = off + 2;
  if (len & 0x8000) {
    len = ((len & 0x7fff) << 16) | ((u8[p] ?? 0) | ((u8[p + 1] ?? 0) << 8));
    p += 2;
  }
  const count = Math.min(len, Math.max(0, Math.floor((u8.length - p) / 2)));
  let out = '';
  for (let i = 0; i < count; i++) {
    const cu = (u8[p + i * 2] ?? 0) | ((u8[p + i * 2 + 1] ?? 0) << 8);
    out += String.fromCharCode(cu);
  }
  return out;
}

export function parseStringPool(u8: Uint8Array, chunkStart: number): string[] {
  const r = new Reader(u8, chunkStart);
  r.readU16(); // type
  const headerSize = r.readU16();
  r.readU32(); // chunk size
  const stringCount = r.readU32();
  r.readU32(); // style count
  const flags = r.readU32();
  const stringsStart = r.readU32();
  r.readU32(); // styles start
  const utf8 = (flags & 0x100) !== 0;
  const offsetsBase = chunkStart + headerSize;
  const stringsBase = chunkStart + stringsStart;
  const count = Math.min(stringCount, Math.max(0, Math.floor((u8.length - offsetsBase) / 4)));
  const out: string[] = [];
  for (let i = 0; i < count; i++) {
    const rel = r.u32At(offsetsBase + i * 4);
    const off = stringsBase + rel;
    if (rel === 0xffffffff || off >= u8.length) { out.push(''); continue; }
    try {
      out.push(utf8 ? decodeUtf8String(u8, off) : decodeUtf16String(u8, off));
    } catch {
      out.push('');
    }
  }
  return out;
}

function formatFloatBits(bits: number): string {
  const f = new Float32Array(new Uint32Array([bits >>> 0]).buffer)[0];
  return String(f);
}

export function typedValueToString(dataType: number, data: number, pool: string[]): string {
  switch (dataType) {
    case 0x00: return '';
    case 0x01: return `@0x${(data >>> 0).toString(16)}`;
    case 0x02: return `?0x${(data >>> 0).toString(16)}`;
    case 0x03: return pool[data] ?? '';
    case 0x04: return formatFloatBits(data);
    case 0x10: return String(data | 0);
    case 0x11: return `0x${(data >>> 0).toString(16)}`;
    case 0x12: return data !== 0 ? 'true' : 'false';
    case 0x1c: case 0x1d: case 0x1e: case 0x1f:
      return `#${(data >>> 0).toString(16).padStart(8, '0')}`;
    default:
      return `0x${(data >>> 0).toString(16)}`;
  }
}

export function parseAxml(bytes: Uint8Array): { root: AxmlNode | null; pool: string[]; pretty: string } {
  const r = new Reader(bytes);
  let pool: string[] = [];
  let resIds: number[] = [];
  let root: AxmlNode | null = null;
  const stack: AxmlNode[] = [];
  const docType = r.u16At(0);
  let pos = docType === RES_XML_TYPE ? (r.u16At(2) || 8) : 8;
  while (pos + 8 <= bytes.length) {
    const type = r.u16At(pos);
    const headerSize = r.u16At(pos + 2);
    const chunkSize = r.u32At(pos + 4);
    if (chunkSize < 8) break;
    if (type === RES_STRING_POOL_TYPE) {
      pool = parseStringPool(bytes, pos);
    } else if (type === RES_XML_RESOURCE_MAP_TYPE) {
      const n = Math.min(
        Math.max(0, Math.floor((chunkSize - headerSize) / 4)),
        Math.max(0, Math.floor((bytes.length - pos - headerSize) / 4))
      );
      resIds = [];
      for (let i = 0; i < n; i++) resIds.push(r.u32At(pos + headerSize + i * 4));
    } else if (type === RES_XML_START_ELEMENT_TYPE) {
      const ext = pos + 16;
      const nameIdx = r.u32At(ext + 4);
      const attrStart = r.u16At(ext + 8);
      const attrSize = r.u16At(ext + 10);
      const attrCount = r.u16At(ext + 12);
      const attrs: AxmlAttribute[] = [];
      for (let i = 0; i < attrCount; i++) {
        const a = ext + attrStart + i * attrSize;
        if (a + 20 > bytes.length) break;
        const ansIdx = r.u32At(a);
        const anameIdx = r.u32At(a + 4);
        const rawIdx = r.u32At(a + 8);
        const dataType = r.u8At(a + 15);
        const data = r.u32At(a + 16);
        const name = pool[anameIdx] ?? '';
        const ns = ansIdx === 0xffffffff ? '' : pool[ansIdx] ?? '';
        const raw = rawIdx === 0xffffffff ? undefined : pool[rawIdx];
        const value = raw !== undefined && dataType !== 0x03 ? raw : typedValueToString(dataType, data, pool);
        attrs.push({ ns, name, value, raw, dataType, data, resId: resIds[anameIdx] });
      }
      const node: AxmlNode = { name: pool[nameIdx] ?? '', attrs, children: [] };
      const parent = stack[stack.length - 1];
      if (parent) parent.children.push(node);
      else if (!root) root = node;
      stack.push(node);
    } else if (type === RES_XML_END_ELEMENT_TYPE) {
      stack.pop();
    }
    pos += chunkSize;
  }
  return { root, pool, pretty: root ? prettyXml(root, 0) : '' };
}

function prettyXml(node: AxmlNode, depth: number): string {
  const pad = '  '.repeat(depth);
  const attrs = node.attrs.map((a) => {
    const prefix = a.ns === ANDROID_NS ? 'android:' : a.ns ? `${a.ns.split('/').pop()}:` : '';
    return `${prefix}${a.name}="${a.value.replace(/"/g, '&quot;')}"`;
  });
  const open = attrs.length ? `${node.name}\n${pad}  ${attrs.join(`\n${pad}  `)}` : node.name;
  if (node.children.length === 0) {
    return attrs.length ? `${pad}<${open} />` : `${pad}<${node.name} />`;
  }
  const kids = node.children.map((c) => prettyXml(c, depth + 1)).join('\n');
  return attrs.length ? `${pad}<${open}>\n${kids}\n${pad}</${node.name}>` : `${pad}<${node.name}>\n${kids}\n${pad}</${node.name}>`;
}

/** Parse a resource table into a map of resource id -> best value (prefers default config). */
export function parseArsc(bytes: Uint8Array): Map<number, string> {
  const values = new Map<number, string>();
  const scores = new Map<number, number>();
  try {
    const r = new Reader(bytes);
    if (r.u16At(0) !== RES_TABLE_TYPE) return values;
    let pos = r.u16At(2) || 12;
    let globalPool: string[] = [];
    if (r.u16At(pos) === RES_STRING_POOL_TYPE) {
      globalPool = parseStringPool(bytes, pos);
      pos += r.u32At(pos + 4);
    }
    while (pos + 8 <= bytes.length) {
      const type = r.u16At(pos);
      const chunkSize = r.u32At(pos + 4);
      if (chunkSize < 8) break;
      if (type === RES_TABLE_PACKAGE_TYPE) parsePackage(bytes, pos, chunkSize, globalPool, values, scores);
      pos += chunkSize;
    }
  } catch {
    // Resource parsing is best-effort.
  }
  return values;
}

function parsePackage(
  bytes: Uint8Array, pkgStart: number, pkgSize: number, globalPool: string[],
  values: Map<number, string>, scores: Map<number, number>,
): void {
  const r = new Reader(bytes);
  const headerSize = r.u16At(pkgStart + 2);
  const pkgId = r.u32At(pkgStart + 8);
  let pos = pkgStart + headerSize;
  const end = Math.min(bytes.length, pkgStart + pkgSize);
  while (pos + 8 <= end) {
    const type = r.u16At(pos);
    const chunkSize = r.u32At(pos + 4);
    if (chunkSize < 8) break;
    if (type === RES_TABLE_TYPE_TYPE) {
      const cHeaderSize = r.u16At(pos + 2);
      const typeId = r.u8At(pos + 8);
      const flags = r.u8At(pos + 9);
      const entryCount = r.u32At(pos + 12);
      const entriesStart = r.u32At(pos + 16);
      // Config score: default (all-zero config) wins over locale/density-specific configs.
      const cfgSize = r.u32At(pos + 20);
      let nonZero = false;
      const cfgEnd = Math.min(pos + 20 + cfgSize, end);
      for (let i = pos + 24; i < cfgEnd; i++) {
        if (bytes[i] !== 0) { nonZero = true; break; }
      }
      const score = nonZero ? 1 : 0;
      const offsetsBase = pos + cHeaderSize;
      const entriesBase = pos + entriesStart;
      const entries: [number, number][] = [];
      const tableBytes = Math.max(0, end - offsetsBase);
      if (flags & 0x01) {
        const count = Math.min(entryCount, Math.floor(tableBytes / 4));
        for (let i = 0; i < count; i++) {
          const p = offsetsBase + i * 4;
          if (p + 4 > end) break;
          entries.push([r.u16At(p), r.u16At(p + 2) * 4]);
        }
      } else if (flags & 0x02) {
        const count = Math.min(entryCount, Math.floor(tableBytes / 2));
        for (let i = 0; i < count; i++) {
          const o = r.u16At(offsetsBase + i * 2);
          if (o !== 0xffff) entries.push([i, o * 4]);
        }
      } else {
        const count = Math.min(entryCount, Math.floor(tableBytes / 4));
        for (let i = 0; i < count; i++) {
          const o = r.u32At(offsetsBase + i * 4);
          if (o !== 0xffffffff) entries.push([i, o]);
        }
      }
      for (const [entryIdx, entryOff] of entries) {
        const ep = entriesBase + entryOff;
        if (ep + 8 > end) continue;
        const eSize = r.u16At(ep);
        const eFlags = r.u16At(ep + 2);
        if (eFlags & 0x0001) continue; // bag / map entry
        const vp = ep + eSize;
        if (vp + 8 > end) continue;
        const dataType = r.u8At(vp + 3);
        const data = r.u32At(vp + 4);
        const resId = (((pkgId & 0xff) << 24) | ((typeId & 0xff) << 16) | entryIdx) >>> 0;
        const val = typedValueToString(dataType, data, globalPool);
        const prevScore = scores.get(resId);
        if (prevScore === undefined || score < prevScore) {
          values.set(resId, val);
          scores.set(resId, score);
        }
      }
    }
    pos += chunkSize;
  }
}

function findAttr(node: AxmlNode, name: string, ns?: string): AxmlAttribute | undefined {
  return node.attrs.find((a) => a.name === name && (ns === undefined || a.ns === ns));
}

function androidAttr(node: AxmlNode, name: string): AxmlAttribute | undefined {
  return node.attrs.find((a) => a.name === name && (a.ns === ANDROID_NS || a.ns === '')) ?? node.attrs.find((a) => a.name === name);
}

function resolveValue(value: string | undefined, resources: Map<number, string>): string | undefined {
  if (!value) return value;
  const m = /^@0x([0-9a-f]+)$/i.exec(value);
  if (m) {
    const id = parseInt(m[1], 16) >>> 0;
    return resources.get(id) ?? value;
  }
  return value;
}

function intOf(value: string | undefined): number | undefined {
  if (value === undefined) return undefined;
  const n = Number(value);
  return Number.isFinite(n) ? n : undefined;
}

function boolOf(value: string | undefined): boolean | undefined {
  if (value === 'true') return true;
  if (value === 'false') return false;
  return undefined;
}

export function extractManifest(root: AxmlNode | null, resources: Map<number, string>, rawXml: string): ManifestInfo {
  const info: ManifestInfo = { permissions: [], features: [], components: [], usesLibraries: [], rawXml, warnings: [] };
  if (!root) { info.warnings.push('No manifest root element'); return info; }
  const manifest = root.name === 'manifest' ? root : root.children.find((c) => c.name === 'manifest');
  if (!manifest) { info.warnings.push('No <manifest> element in binary XML'); return info; }
  const pkg = findAttr(manifest, 'package');
  info.packageName = pkg?.value;
  const split = findAttr(manifest, 'split');
  if (split?.value) info.splitName = split.value;
  info.lineFindings = analyzeManifestLines(rawXml);
  info.versionName = resolveValue(findAttr(manifest, 'versionName')?.value, resources);
  info.versionCode = intOf(findAttr(manifest, 'versionCode')?.value);
  info.compileSdk = resolveValue(findAttr(manifest, 'compileSdkVersion')?.value, resources) ?? findAttr(manifest, 'platformBuildVersionCode')?.value;

  const fixName = (name: string | undefined): string => {
    if (!name) return '';
    if (name.startsWith('.')) return (info.packageName ?? '') + name;
    if (!name.includes('.')) return (info.packageName ? info.packageName + '.' + name : name);
    return name;
  };

  for (const child of manifest.children) {
    if (child.name === 'uses-sdk') {
      info.minSdk = intOf(androidAttr(child, 'minSdkVersion')?.value ?? androidAttr(child, 'minSdkVersion')?.raw);
      info.targetSdk = intOf(androidAttr(child, 'targetSdkVersion')?.value ?? androidAttr(child, 'targetSdkVersion')?.raw);
    } else if (child.name === 'uses-permission' || child.name === 'uses-permission-sdk-23') {
      const p = androidAttr(child, 'name')?.value;
      if (p) info.permissions.push(p);
    } else if (child.name === 'uses-feature') {
      const f = androidAttr(child, 'name')?.value ?? androidAttr(child, 'glEsVersion')?.value;
      if (f) info.features.push(f);
    } else if (child.name === 'uses-library') {
      const l = androidAttr(child, 'name')?.value;
      if (l) info.usesLibraries.push(l);
    } else if (child.name === 'application') {
      const labelAttr = androidAttr(child, 'label');
      info.appLabelRaw = labelAttr?.value;
      info.appLabel = resolveValue(labelAttr?.value, resources);
      info.appIcon = resolveValue(androidAttr(child, 'icon')?.value, resources);
      info.debuggable = boolOf(androidAttr(child, 'debuggable')?.value);
      info.allowBackup = boolOf(androidAttr(child, 'allowBackup')?.value);
      info.usesCleartextTraffic = boolOf(androidAttr(child, 'usesCleartextTraffic')?.value);
      if (androidAttr(child, 'hasCode')?.value === 'false') {
        info.warnings.push('android:hasCode is false');
      }
      for (const comp of child.children) {
        if (comp.name !== 'activity' && comp.name !== 'activity-alias' && comp.name !== 'service'
          && comp.name !== 'receiver' && comp.name !== 'provider') continue;
        const cname = fixName(androidAttr(comp, 'name')?.value);
        const actions: string[] = [];
        let isLauncher = false;
        for (const f of comp.children) {
          if (f.name !== 'intent-filter') continue;
          let hasMain = false;
          let hasLauncher = false;
          for (const a of f.children) {
            if (a.name === 'action') {
              const an = androidAttr(a, 'name')?.value;
              if (an) { actions.push(an); if (an === 'android.intent.action.MAIN') hasMain = true; }
            } else if (a.name === 'category') {
              if (androidAttr(a, 'name')?.value === 'android.intent.category.LAUNCHER') hasLauncher = true;
            }
          }
          if (hasMain && hasLauncher) isLauncher = true;
        }
        if (isLauncher && !info.mainActivity) info.mainActivity = cname;
        info.components.push({
          kind: comp.name, name: cname,
          exported: boolOf(androidAttr(comp, 'exported')?.value) ?? null,
          enabled: boolOf(androidAttr(comp, 'enabled')?.value) ?? null,
          intentActions: actions, isLauncher,
        });
      }
    }
  }
  return info;
}

export { RES_XML_TYPE };
