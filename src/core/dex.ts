/**
 * DEX file parser and Smali listing builder.
 * Implemented from the public DEX format specification (Android Open Source Project).
 */

import { Reader, decodeMutf8At } from './bytes';
import {
  decodeCode, formatSmali, labelForPc, resolveRef,
  type DalvikInsn, type RefResolver,
} from './dalvik';

export interface Xref {
  fromRef: string;
  fromLabel: string;
  addr: number;
  kind: 'call' | 'field' | 'string' | 'type';
}

export interface DexHeader {
  version: string;
  checksum: number;
  signature: string;
  fileSize: number;
  headerSize: number;
  endianTag: number;
  mapOff: number;
  stringIdsSize: number;
  stringIdsOff: number;
  typeIdsSize: number;
  typeIdsOff: number;
  protoIdsSize: number;
  protoIdsOff: number;
  fieldIdsSize: number;
  fieldIdsOff: number;
  methodIdsSize: number;
  methodIdsOff: number;
  classDefsSize: number;
  classDefsOff: number;
  dataSize: number;
  dataOff: number;
}

export interface DexProto {
  idx: number;
  shorty: string;
  returnType: string;
  params: string[];
  descriptor: string;
}

export interface DexFieldRef {
  idx: number;
  classType: string;
  type: string;
  name: string;
  ref: string;
}

export interface DexMethodRef {
  idx: number;
  classType: string;
  proto: DexProto;
  name: string;
  ref: string;
}

export interface DexTryHandler {
  type: string | null;
  addr: number;
}

export interface DexTry {
  start: number;
  end: number;
  handlers: DexTryHandler[];
}

export interface DexLine {
  pc: number;
  line: number;
}

export interface DexCode {
  registersSize: number;
  insSize: number;
  outsSize: number;
  triesSize: number;
  debugInfoOff: number;
  units: Uint16Array;
  insns: DalvikInsn[];
  tries: DexTry[];
  lines: DexLine[];
}

export interface DexField {
  idx: number;
  access: number;
  name: string;
  type: string;
  classType: string;
  ref: string;
  isStatic: boolean;
}

export interface DexMethod {
  idx: number;
  dexIndex: number;
  access: number;
  name: string;
  classType: string;
  proto: DexProto;
  ref: string;
  isStatic: boolean;
  isDirect: boolean;
  constructor: boolean;
  codeOff: number;
  code?: DexCode;
  codeLoaded?: boolean;
  sourceFile?: string;
  label: string;
}

export interface DexClass {
  idx: number;
  descriptor: string;
  name: string;
  packageName: string;
  simpleName: string;
  access: number;
  superClass?: string;
  interfaces: string[];
  sourceFile?: string;
  staticFields: DexField[];
  instanceFields: DexField[];
  directMethods: DexMethod[];
  virtualMethods: DexMethod[];
}

export interface DexSection {
  name: string;
  offset: number;
  size: number;
}

export interface DexFile {
  index: number;
  name: string;
  bytes: Uint8Array;
  header: DexHeader;
  strings: string[];
  stringOffsets: number[];
  types: string[];
  protos: DexProto[];
  fieldRefs: DexFieldRef[];
  methodRefs: DexMethodRef[];
  classes: DexClass[];
  methods: DexMethod[];
  sections: DexSection[];
}

export function accessFlagNames(flags: number, kind: 'class' | 'method' | 'field'): string[] {
  const out: string[] = [];
  const add = (bit: number, name: string) => {
    if (flags & bit) out.push(name);
  };
  if (kind === 'class') {
    add(0x1, 'public');
    add(0x10, 'final');
    add(0x200, 'interface');
    add(0x400, 'abstract');
    add(0x1000, 'synthetic');
    add(0x2000, 'annotation');
    add(0x4000, 'enum');
  } else if (kind === 'method') {
    add(0x1, 'public');
    add(0x2, 'private');
    add(0x4, 'protected');
    add(0x8, 'static');
    add(0x10, 'final');
    add(0x20, 'synchronized');
    add(0x40, 'bridge');
    add(0x80, 'varargs');
    add(0x100, 'native');
    add(0x200, 'interface');
    add(0x400, 'abstract');
    add(0x800, 'strict');
    add(0x1000, 'synthetic');
    add(0x10000, 'constructor');
    add(0x20000, 'declared-synchronized');
  } else {
    add(0x1, 'public');
    add(0x2, 'private');
    add(0x4, 'protected');
    add(0x8, 'static');
    add(0x10, 'final');
    add(0x40, 'volatile');
    add(0x80, 'transient');
    add(0x1000, 'synthetic');
    add(0x4000, 'enum');
  }
  return out;
}

const PRIMITIVES: Record<string, string> = {
  V: 'void', Z: 'boolean', B: 'byte', S: 'short', C: 'char', I: 'int', J: 'long', F: 'float', D: 'double',
};

/** Split a descriptor parameter list such as "ILjava/lang/String;[I" into ["I","Ljava/lang/String;","[I"]. */
export function splitTypeList(desc: string): string[] {
  const out: string[] = [];
  let i = 0;
  while (i < desc.length) {
    const start = i;
    while (desc[i] === '[') i++;
    if (desc[i] === 'L') {
      const semi = desc.indexOf(';', i);
      if (semi < 0) { out.push(desc.slice(start)); break; }
      i = semi + 1;
    } else {
      i++;
    }
    out.push(desc.slice(start, i));
  }
  return out;
}

/** Java-style readable type name. Keeps simple names for java.lang types. */
export function javaType(desc: string): string {
  if (!desc) return '?';
  if (PRIMITIVES[desc]) return PRIMITIVES[desc];
  let dims = 0;
  let d = desc;
  while (d.startsWith('[')) { dims++; d = d.slice(1); }
  let base: string;
  if (PRIMITIVES[d]) base = PRIMITIVES[d];
  else if (d.startsWith('L') && d.endsWith(';')) {
    const full = d.slice(1, -1).replace(/\//g, '.').replace(/\$/g, '.');
    if (full.startsWith('java.lang.')) base = full.slice('java.lang.'.length);
    else base = full;
  } else base = d || '?';
  return base + '[]'.repeat(dims);
}

export function shortClass(desc: string): string {
  if (desc.startsWith('L') && desc.endsWith(';')) {
    const inner = desc.slice(1, -1);
    const idx = inner.lastIndexOf('/');
    const name = idx >= 0 ? inner.slice(idx + 1) : inner;
    if (inner.startsWith('java/lang/')) return name;
    return name.replace(/\$/g, '.');
  }
  return javaType(desc);
}

export interface ParsedMethodRef {
  classType: string;
  name: string;
  params: string[];
  returnType: string;
}

export function parseMethodRef(ref: string): ParsedMethodRef | null {
  const m = /^(.+?)->([^()]+)\((.*)\)(.+)$/.exec(ref);
  if (!m) return null;
  return { classType: m[1], name: m[2], params: splitTypeList(m[3]), returnType: m[4] };
}

export function parseFieldRef(ref: string): { classType: string; name: string; type: string } | null {
  const m = /^(.+?)->([^:]+):(.+)$/.exec(ref);
  if (!m) return null;
  return { classType: m[1], name: m[2], type: m[3] };
}

/** Human readable label for a method ref, e.g. "Vault.factorial(int)". */
export function methodLabelFromRef(ref: string): string {
  const p = parseMethodRef(ref);
  if (!p) return ref;
  const args = p.params.map(javaType).join(', ');
  const cls = shortClass(p.classType);
  if (p.name === '<init>') return `${cls}(${args})`;
  if (p.name === '<clinit>') return `${cls}.<clinit>()`;
  return `${cls}.${p.name}(${args})`;
}

export function methodLabel(m: { classType: string; name: string; proto: DexProto }): string {
  const args = m.proto.params.map(javaType).join(', ');
  const cls = shortClass(m.classType);
  if (m.name === '<init>') return `${cls}(${args})`;
  if (m.name === '<clinit>') return `${cls}.<clinit>()`;
  return `${cls}.${m.name}(${args})`;
}

function descriptorParts(desc: string): { packageName: string; simpleName: string; name: string } {
  if (desc.startsWith('L') && desc.endsWith(';')) {
    const inner = desc.slice(1, -1);
    const slash = inner.lastIndexOf('/');
    const pkg = slash >= 0 ? inner.slice(0, slash).replace(/\//g, '.') : '';
    const simple = slash >= 0 ? inner.slice(slash + 1) : inner;
    return { packageName: pkg, simpleName: simple, name: pkg ? `${pkg}.${simple}` : simple };
  }
  return { packageName: '', simpleName: desc, name: desc };
}

function parseDebugLines(r: Reader, off: number): DexLine[] {
  const lines: DexLine[] = [];
  if (!off || off >= r.length) return lines;
  try {
    const d = new Reader(r.u8, off);
    const lineStart = d.readUleb();
    const paramsSize = d.readUleb();
    for (let i = 0; i < paramsSize && d.remaining > 0; i++) d.readUlebp1();
    let pc = 0;
    let line = lineStart;
    for (let guard = 0; guard < 2_000_000 && d.remaining > 0; guard++) {
      const op = d.readU8();
      if (op === 0x00) break;
      if (op === 0x01) {
        pc += d.readUleb();
      } else if (op === 0x02) {
        line += d.readSleb();
      } else if (op === 0x03) {
        d.readUleb(); d.readUlebp1(); d.readUlebp1();
      } else if (op === 0x04) {
        d.readUleb(); d.readUlebp1(); d.readUlebp1(); d.readUlebp1();
      } else if (op === 0x05 || op === 0x06) {
        d.readUleb();
      } else if (op === 0x09) {
        d.readUlebp1(); // set file
      } else if (op >= 0x0a) {
        const adjusted = op - 0x0a;
        line += -4 + (adjusted % 15);
        pc += Math.floor(adjusted / 15);
        lines.push({ pc, line });
      }
    }
  } catch {
    // Malformed debug info must never break disassembly.
  }
  return lines;
}

function parseCodeItem(u8: Uint8Array, off: number, types: string[]): DexCode | undefined {
  if (!off || off + 16 > u8.length) return undefined;
  const r = new Reader(u8, off);
  const registersSize = r.readU16();
  const insSize = r.readU16();
  const outsSize = r.readU16();
  const triesSize = r.readU16();
  const debugInfoOff = r.readU32();
  const insnsSize = r.readU32();
  if (off + 16 + insnsSize * 2 > u8.length) return undefined;
  const units = new Uint16Array(insnsSize);
  for (let i = 0; i < insnsSize; i++) units[i] = r.u16At(off + 16 + i * 2);
  const insns = decodeCode(units);
  const tries: DexTry[] = [];
  if (triesSize > 0) {
    let triesBase = off + 16 + insnsSize * 2;
    if (insnsSize % 2 === 1) triesBase += 2;
    const handlersBase = triesBase + triesSize * 8;
    for (let t = 0; t < triesSize; t++) {
      const base = triesBase + t * 8;
      const start = r.u32At(base);
      const count = r.u16At(base + 4);
      const handlerOff = r.u16At(base + 6);
      const handlers: DexTryHandler[] = [];
      const hp = handlersBase + handlerOff;
      if (hp < u8.length) {
        const hr = new Reader(u8, hp);
        const size = hr.readSleb();
        const pairCount = Math.min(Math.abs(size), Math.floor(hr.remaining / 2));
        for (let k = 0; k < pairCount; k++) {
          const typeIdx = hr.readUleb();
          const addr = hr.readUleb();
          handlers.push({ type: types[typeIdx] ?? `type@${typeIdx}`, addr });
        }
        if (size <= 0) {
          const addr = hr.readUleb();
          handlers.push({ type: null, addr });
        }
      }
      tries.push({ start, end: start + count, handlers });
    }
  }
  const lines = debugInfoOff ? parseDebugLines(r, debugInfoOff) : [];
  return { registersSize, insSize, outsSize, triesSize, debugInfoOff, units, insns, tries, lines };
}

export function getMethodCode(dex: DexFile, m: DexMethod): DexCode | undefined {
  if (m.codeLoaded) return m.code;
  m.codeLoaded = true;
  m.code = m.codeOff ? parseCodeItem(dex.bytes, m.codeOff, dex.types) : undefined;
  return m.code;
}

export function parseDex(bytes: Uint8Array, name = 'classes.dex', index = 0): DexFile {
  if (bytes.length < 112) throw new Error('DEX file is too small');
  const magic = String.fromCharCode(...bytes.subarray(0, 4));
  if (magic !== 'dex\n') throw new Error('Not a DEX file (bad magic)');
  const version = String.fromCharCode(bytes[4], bytes[5], bytes[6]).replace(/\0/g, '');
  const r = new Reader(bytes);
  const checksum = r.u32At(8);
  const signature = Array.from(bytes.subarray(12, 32), (b) => b.toString(16).padStart(2, '0')).join('');
  const header: DexHeader = {
    version,
    checksum,
    signature,
    fileSize: r.u32At(32),
    headerSize: r.u32At(36),
    endianTag: r.u32At(40),
    mapOff: r.u32At(52),
    stringIdsSize: r.u32At(56), stringIdsOff: r.u32At(60),
    typeIdsSize: r.u32At(64), typeIdsOff: r.u32At(68),
    protoIdsSize: r.u32At(72), protoIdsOff: r.u32At(76),
    fieldIdsSize: r.u32At(80), fieldIdsOff: r.u32At(84),
    methodIdsSize: r.u32At(88), methodIdsOff: r.u32At(92),
    classDefsSize: r.u32At(96), classDefsOff: r.u32At(100),
    dataSize: r.u32At(104), dataOff: r.u32At(108),
  };
  if (header.endianTag !== 0x12345678) throw new Error('Unsupported DEX byte order');

  // Every index table must fit inside the file before any parser loops over it.
  const tables: [string, number, number, number][] = [
    ['string_ids', header.stringIdsOff, header.stringIdsSize, 4],
    ['type_ids', header.typeIdsOff, header.typeIdsSize, 4],
    ['proto_ids', header.protoIdsOff, header.protoIdsSize, 12],
    ['field_ids', header.fieldIdsOff, header.fieldIdsSize, 8],
    ['method_ids', header.methodIdsOff, header.methodIdsSize, 8],
    ['class_defs', header.classDefsOff, header.classDefsSize, 32],
  ];
  for (const [label, off, count, itemSize] of tables) {
    if (count > 0 && (off < 112 || off + count * itemSize > bytes.length)) {
      throw new Error(`DEX header: ${label} table is out of range`);
    }
  }

  const strings: string[] = new Array(header.stringIdsSize);
  const stringOffsets: number[] = new Array(header.stringIdsSize);
  for (let i = 0; i < header.stringIdsSize; i++) {
    const dataOff = r.u32At(header.stringIdsOff + i * 4);
    stringOffsets[i] = dataOff;
    strings[i] = dataOff > 0 && dataOff < bytes.length ? decodeMutf8At(bytes, dataOff).value : '';
  }

  const types: string[] = new Array(header.typeIdsSize);
  for (let i = 0; i < header.typeIdsSize; i++) {
    const descIdx = r.u32At(header.typeIdsOff + i * 4);
    types[i] = strings[descIdx] ?? `Linvalid${i};`;
  }

  const protos: DexProto[] = new Array(header.protoIdsSize);
  for (let i = 0; i < header.protoIdsSize; i++) {
    const base = header.protoIdsOff + i * 12;
    const shorty = strings[r.u32At(base)] ?? '';
    const returnType = types[r.u32At(base + 4)] ?? 'V';
    const paramsOff = r.u32At(base + 8);
    const params: string[] = [];
    if (paramsOff > 0 && paramsOff + 4 <= bytes.length) {
      const count = Math.min(r.u32At(paramsOff), Math.floor((bytes.length - paramsOff - 4) / 2));
      for (let k = 0; k < count; k++) {
        const t = r.u16At(paramsOff + 4 + k * 2);
        params.push(types[t] ?? `Linvalid${t};`);
      }
    }
    protos[i] = { idx: i, shorty, returnType, params, descriptor: `(${params.join('')})${returnType}` };
  }

  const fieldRefs: DexFieldRef[] = new Array(header.fieldIdsSize);
  for (let i = 0; i < header.fieldIdsSize; i++) {
    const base = header.fieldIdsOff + i * 8;
    const classType = types[r.u16At(base)] ?? 'L?;';
    const type = types[r.u16At(base + 2)] ?? '?';
    const fname = strings[r.u32At(base + 4)] ?? '?';
    fieldRefs[i] = { idx: i, classType, type, name: fname, ref: `${classType}->${fname}:${type}` };
  }

  const methodRefs: DexMethodRef[] = new Array(header.methodIdsSize);
  for (let i = 0; i < header.methodIdsSize; i++) {
    const base = header.methodIdsOff + i * 8;
    const classType = types[r.u16At(base)] ?? 'L?;';
    const proto = protos[r.u16At(base + 2)] ?? { idx: 0, shorty: '', returnType: 'V', params: [], descriptor: '()V' };
    const mname = strings[r.u32At(base + 4)] ?? '?';
    methodRefs[i] = { idx: i, classType, proto, name: mname, ref: `${classType}->${mname}${proto.descriptor}` };
  }

  const classes: DexClass[] = [];
  const methods: DexMethod[] = [];
  for (let c = 0; c < header.classDefsSize; c++) {
    const base = header.classDefsOff + c * 32;
    const classIdx = r.u32At(base);
    const access = r.u32At(base + 4);
    const superIdx = r.u32At(base + 8);
    const interfacesOff = r.u32At(base + 12);
    const sourceIdx = r.u32At(base + 16);
    const classDataOff = r.u32At(base + 24);
    const descriptor = types[classIdx] ?? `Linvalid${classIdx};`;
    const parts = descriptorParts(descriptor);
    const interfaces: string[] = [];
    if (interfacesOff > 0 && interfacesOff + 4 <= bytes.length) {
      const count = Math.min(r.u32At(interfacesOff), Math.floor((bytes.length - interfacesOff - 4) / 2));
      for (let k = 0; k < count; k++) interfaces.push(types[r.u16At(interfacesOff + 4 + k * 2)] ?? '');
    }
    const sourceFile = sourceIdx !== 0xffffffff ? strings[sourceIdx] : undefined;
    const cls: DexClass = {
      idx: c, descriptor, name: parts.name, packageName: parts.packageName, simpleName: parts.simpleName,
      access, superClass: superIdx !== 0xffffffff ? types[superIdx] : undefined, interfaces, sourceFile,
      staticFields: [], instanceFields: [], directMethods: [], virtualMethods: [],
    };

    if (classDataOff > 0 && classDataOff < bytes.length) {
      const d = new Reader(bytes, classDataOff);
      const staticFieldsSize = d.readUleb();
      const instanceFieldsSize = d.readUleb();
      const directMethodsSize = d.readUleb();
      const virtualMethodsSize = d.readUleb();

      const readFields = (count: number, isStatic: boolean, target: DexField[]) => {
        let fieldIdx = 0;
        for (let k = 0; k < count && d.remaining > 0; k++) {
          fieldIdx += d.readUleb();
          const faccess = d.readUleb();
          const fr = fieldRefs[fieldIdx];
          if (!fr) continue;
          target.push({
            idx: fieldIdx, access: faccess, name: fr.name, type: fr.type, classType: fr.classType,
            ref: fr.ref, isStatic,
          });
        }
      };
      readFields(staticFieldsSize, true, cls.staticFields);
      readFields(instanceFieldsSize, false, cls.instanceFields);

      const readMethods = (count: number, isDirect: boolean, target: DexMethod[]) => {
        let methodIdx = 0;
        for (let k = 0; k < count && d.remaining > 0; k++) {
          methodIdx += d.readUleb();
          const maccess = d.readUleb();
          const codeOff = d.readUleb();
          const mr = methodRefs[methodIdx];
          if (!mr) continue;
          const m: DexMethod = {
            idx: methodIdx, dexIndex: index, access: maccess, name: mr.name, classType: mr.classType,
            proto: mr.proto, ref: mr.ref, isStatic: (maccess & 0x8) !== 0, isDirect,
            constructor: mr.name === '<init>' || mr.name === '<clinit>', codeOff, sourceFile,
            label: methodLabel({ classType: mr.classType, name: mr.name, proto: mr.proto }),
          };
          target.push(m);
          methods.push(m);
        }
      };
      readMethods(directMethodsSize, true, cls.directMethods);
      readMethods(virtualMethodsSize, false, cls.virtualMethods);
    }
    classes.push(cls);
  }

  const sections: DexSection[] = [];
  const pushSection = (sname: string, offset: number, size: number) => {
    if (size > 0 && offset > 0) sections.push({ name: sname, offset, size });
  };
  pushSection('header', 0, header.headerSize || 112);
  pushSection('string_ids', header.stringIdsOff, header.stringIdsSize * 4);
  pushSection('type_ids', header.typeIdsOff, header.typeIdsSize * 4);
  pushSection('proto_ids', header.protoIdsOff, header.protoIdsSize * 12);
  pushSection('field_ids', header.fieldIdsOff, header.fieldIdsSize * 8);
  pushSection('method_ids', header.methodIdsOff, header.methodIdsSize * 8);
  pushSection('class_defs', header.classDefsOff, header.classDefsSize * 32);
  pushSection('data', header.dataOff, header.dataSize);
  sections.sort((a, b) => a.offset - b.offset);

  return {
    index, name, bytes, header, strings, stringOffsets, types, protos, fieldRefs, methodRefs, classes, methods, sections,
  };
}

export function dexResolver(dex: DexFile): RefResolver {
  return {
    string: (i) => dex.strings[i] ?? '',
    type: (i) => dex.types[i] ?? `Linvalid${i};`,
    field: (i) => dex.fieldRefs[i]?.ref ?? `field@${i}`,
    method: (i) => dex.methodRefs[i]?.ref ?? `method@${i}`,
    proto: (i) => dex.protos[i]?.descriptor ?? `proto@${i}`,
    methodHandle: (i) => `method_handle@${i}`,
    callSite: (i) => `call_site@${i}`,
  };
}

export interface DexListingLine {
  kind: 'label' | 'insn' | 'directive';
  pc?: number;
  addr?: number;
  text: string;
  comment?: string;
  ref?: { kind: 'method' | 'field' | 'type' | 'string' | 'label'; text: string; target: string };
  switchTargets?: { key: number; label: string }[];
}

export interface MethodListing {
  header: string[];
  lines: DexListingLine[];
  footer: string[];
}

/** Build a Smali-style listing for a method, with labels and line directives. */
export function buildMethodListing(dex: DexFile, method: DexMethod): MethodListing {
  const res = dexResolver(dex);
  const code = getMethodCode(dex, method);
  const flags = accessFlagNames(method.access, 'method').join(' ');
  const header = [
    `.method ${flags} ${method.name}(${method.proto.params.join('')})${method.proto.returnType}`.replace(/\s+/g, ' '),
    `    .registers ${code?.registersSize ?? 0}`,
  ];
  if (!code) {
    return { header: [...header, '.end method', '    # no code (abstract or native)'], lines: [], footer: [] };
  }

  const labels = new Set<number>();
  for (const insn of code.insns) {
    if (insn.isPayload) continue;
    if (insn.target !== undefined && (insn.mnemonic.startsWith('goto') || insn.mnemonic.startsWith('if-')
      || insn.mnemonic === 'fill-array-data')) {
      labels.add(insn.target);
    }
    if (insn.switchCases) for (const sc of insn.switchCases) labels.add(sc.targetPc);
  }
  for (const t of code.tries) {
    labels.add(t.start);
    labels.add(t.end);
    for (const h of t.handlers) labels.add(h.addr);
  }

  const lineAt = (pc: number): number => {
    let line = 0;
    for (const l of code.lines) {
      if (l.pc <= pc) line = l.line;
      else break;
    }
    return line;
  };

  const lines: DexListingLine[] = [];
  let lastLine = -1;
  const sortedLabels = [...labels].sort((a, b) => a - b);
  let labelIdx = 0;
  const flushLabelsUpTo = (pc: number) => {
    while (labelIdx < sortedLabels.length && sortedLabels[labelIdx] <= pc) {
      const at = sortedLabels[labelIdx++];
      // Only emit labels that point at a real instruction or the end of the method.
      const hasInsn = code.insns.some((i) => !i.isPayload && i.pc === at);
      if (hasInsn || at === code.units.length) {
        lines.push({ kind: 'label', pc: at, text: labelForPc(at) });
      }
    }
  };

  for (const insn of code.insns) {
    if (insn.isPayload) continue;
    flushLabelsUpTo(insn.pc);
    if (code.lines.length) {
      const ln = lineAt(insn.pc);
      if (ln > 0 && ln !== lastLine) {
        lines.push({ kind: 'directive', pc: insn.pc, text: `.line ${ln}` });
        lastLine = ln;
      }
    }
    const text = formatSmali(insn, res);
    const refInfo = resolveRef(insn, res);
    let ref: DexListingLine['ref'];
    let comment: string | undefined;
    if (refInfo) {
      if (refInfo.kind === 'method') {
        const r = insn.index !== undefined ? dex.methodRefs[insn.index]?.ref : undefined;
        if (r) ref = { kind: 'method', text: refInfo.text, target: r };
      } else if (refInfo.kind === 'field') {
        const r = insn.index !== undefined ? dex.fieldRefs[insn.index]?.ref : undefined;
        if (r) ref = { kind: 'field', text: refInfo.text, target: r };
      } else if (refInfo.kind === 'type') {
        ref = { kind: 'type', text: refInfo.text, target: refInfo.text };
      } else if (refInfo.kind === 'string') {
        ref = { kind: 'string', text: refInfo.text, target: res.string(insn.index ?? 0) };
      }
    } else if (insn.target !== undefined && labels.has(insn.target)
      && !(insn.mnemonic === 'fill-array-data')) {
      const lbl = labelForPc(insn.target);
      ref = { kind: 'label', text: lbl, target: lbl };
    }
    let switchTargets: DexListingLine['switchTargets'];
    if (insn.switchCases && insn.switchCases.length) {
      switchTargets = insn.switchCases.map((sc) => ({ key: sc.key, label: labelForPc(sc.targetPc) }));
      comment = insn.switchCases.length <= 6
        ? insn.switchCases.map((sc) => `${sc.key}: ${labelForPc(sc.targetPc)}`).join(', ')
        : `${insn.switchCases.length} cases`;
      if (ref && ref.kind === 'label') ref = undefined;
    }
    lines.push({
      kind: 'insn', pc: insn.pc, addr: insn.addr, text: `    ${text}`, comment, ref, switchTargets,
    });
  }
  flushLabelsUpTo(Number.POSITIVE_INFINITY);
  if (labels.has(code.units.length) && lines[lines.length - 1]?.text !== labelForPc(code.units.length)) {
    lines.push({ kind: 'label', pc: code.units.length, text: labelForPc(code.units.length) });
  }

  const footer: string[] = [];
  for (const t of code.tries) {
    const range = `{${labelForPc(t.start)} .. ${labelForPc(t.end)}}`;
    for (const h of t.handlers) {
      const type = h.type ? h.type : 'all';
      footer.push(`    .catch ${type} ${range} ${labelForPc(h.addr)}`);
    }
  }
  footer.push('.end method');
  return { header, lines, footer };
}

export interface RawRef {
  fromRef: string;
  fromLabel: string;
  addr: number;
  kind: Xref['kind'];
  target: string;
}

function declOrder(insn: DalvikInsn): 'call' | 'field' | 'string' | 'type' | null {
  const m = insn.mnemonic;
  if (m.startsWith('invoke-')) return 'call';
  if (m.startsWith('iget') || m.startsWith('iput') || m.startsWith('sget') || m.startsWith('sput')) return 'field';
  if (m === 'const-string' || m === 'const-string/jumbo') return 'string';
  if (m === 'const-class' || m === 'new-instance' || m === 'check-cast' || m === 'instance-of'
    || m === 'new-array' || m === 'filled-new-array' || m === 'filled-new-array/range') return 'type';
  return null;
}

export interface ScanDexRefsOptions {
  /** First method index to scan (inclusive). Defaults to 0. */
  from?: number;
  /** Last method index to scan (exclusive). Defaults to dex.methods.length. */
  to?: number;
  /** Stop after collecting this many refs. Unlimited by default. */
  maxRefs?: number;
  onProgress?: (scanned: number, total: number) => void;
}

/** Scan defined methods of a dex and collect outgoing references. */
export function scanDexRefs(dex: DexFile, opts?: ScanDexRefsOptions): RawRef[] {
  const out: RawRef[] = [];
  const from = Math.max(0, Math.min(dex.methods.length, opts?.from ?? 0));
  const to = Math.max(from, Math.min(dex.methods.length, opts?.to ?? dex.methods.length));
  const maxRefs = opts?.maxRefs ?? Number.POSITIVE_INFINITY;
  const total = to - from;
  for (let mi = from; mi < to; mi++) {
    if (out.length >= maxRefs) break;
    const m = dex.methods[mi];
    const code = getMethodCode(dex, m);
    if (code) {
      for (const insn of code.insns) {
        if (insn.isPayload || insn.index === undefined) continue;
        const kind = declOrder(insn);
        if (!kind) continue;
        let target: string | undefined;
        if (kind === 'call') target = dex.methodRefs[insn.index]?.ref;
        else if (kind === 'field') target = dex.fieldRefs[insn.index]?.ref;
        else if (kind === 'string') target = dex.strings[insn.index];
        else if (kind === 'type') target = dex.types[insn.index];
        if (target === undefined) continue;
        out.push({ fromRef: m.ref, fromLabel: m.label, addr: insn.addr, kind, target });
        if (out.length >= maxRefs) break;
      }
    }
    if (opts?.onProgress && ((mi - from + 1) % 200 === 0 || mi + 1 === to)) {
      opts.onProgress(mi - from + 1, total);
    }
  }
  return out;
}
