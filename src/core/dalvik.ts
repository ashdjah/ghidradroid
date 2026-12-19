/**
 * Dalvik bytecode definitions and decoder.
 * Formats follow the public DEX format documentation from the Android Open Source Project.
 */

import { escapeString, signedHex, signedHexLong } from './bytes';

export type InsnFormat =
  | '10x' | '12x' | '11n' | '11x' | '10t' | '20t' | '22x' | '21t' | '21s' | '21h' | '21c'
  | '23x' | '22b' | '22t' | '22s' | '22c' | '30t' | '32x' | '31i' | '31t' | '31c'
  | '35c' | '3rc' | '45cc' | '4rcc' | '51l';

export interface OpDef {
  name: string;
  format: InsnFormat;
}

export const FORMAT_UNITS: Record<InsnFormat, number> = {
  '10x': 1, '12x': 1, '11n': 1, '11x': 1, '10t': 1,
  '20t': 2, '22x': 2, '21t': 2, '21s': 2, '21h': 2, '21c': 2, '23x': 2, '22b': 2, '22t': 2, '22s': 2, '22c': 2,
  '30t': 3, '32x': 3, '31i': 3, '31t': 3, '31c': 3, '35c': 3, '3rc': 3,
  '45cc': 4, '4rcc': 4, '51l': 5,
};

export const OPCODES: (OpDef | null)[] = new Array(256).fill(null);
function def(op: number, name: string, format: InsnFormat): void {
  OPCODES[op] = { name, format };
}

def(0x00, 'nop', '10x');
def(0x01, 'move', '12x');
def(0x02, 'move/from16', '22x');
def(0x03, 'move/16', '32x');
def(0x04, 'move-wide', '12x');
def(0x05, 'move-wide/from16', '22x');
def(0x06, 'move-wide/16', '32x');
def(0x07, 'move-object', '12x');
def(0x08, 'move-object/from16', '22x');
def(0x09, 'move-object/16', '32x');
def(0x0a, 'move-result', '11x');
def(0x0b, 'move-result-wide', '11x');
def(0x0c, 'move-result-object', '11x');
def(0x0d, 'move-exception', '11x');
def(0x0e, 'return-void', '10x');
def(0x0f, 'return', '11x');
def(0x10, 'return-wide', '11x');
def(0x11, 'return-object', '11x');
def(0x12, 'const/4', '11n');
def(0x13, 'const/16', '21s');
def(0x14, 'const', '31i');
def(0x15, 'const/high16', '21h');
def(0x16, 'const-wide/16', '21s');
def(0x17, 'const-wide/32', '31i');
def(0x18, 'const-wide', '51l');
def(0x19, 'const-wide/high16', '21h');
def(0x1a, 'const-string', '21c');
def(0x1b, 'const-string/jumbo', '31c');
def(0x1c, 'const-class', '21c');
def(0x1d, 'monitor-enter', '11x');
def(0x1e, 'monitor-exit', '11x');
def(0x1f, 'check-cast', '21c');
def(0x20, 'instance-of', '22c');
def(0x21, 'array-length', '12x');
def(0x22, 'new-instance', '21c');
def(0x23, 'new-array', '22c');
def(0x24, 'filled-new-array', '35c');
def(0x25, 'filled-new-array/range', '3rc');
def(0x26, 'fill-array-data', '31t');
def(0x27, 'throw', '11x');
def(0x28, 'goto', '10t');
def(0x29, 'goto/16', '20t');
def(0x2a, 'goto/32', '30t');
def(0x2b, 'packed-switch', '31t');
def(0x2c, 'sparse-switch', '31t');

def(0x2d, 'cmpl-float', '23x');
def(0x2e, 'cmpg-float', '23x');
def(0x2f, 'cmpl-double', '23x');
def(0x30, 'cmpg-double', '23x');
def(0x31, 'cmp-long', '23x');

const IF_BINARY = ['if-eq', 'if-ne', 'if-lt', 'if-ge', 'if-gt', 'if-le'];
const IF_ZERO = ['if-eqz', 'if-nez', 'if-ltz', 'if-gez', 'if-gtz', 'if-lez'];
IF_BINARY.forEach((n, i) => def(0x32 + i, n, '22t'));
IF_ZERO.forEach((n, i) => def(0x38 + i, n, '21t'));

const AGET = ['aget', 'aget-wide', 'aget-object', 'aget-boolean', 'aget-byte', 'aget-char', 'aget-short'];
const APUT = ['aput', 'aput-wide', 'aput-object', 'aput-boolean', 'aput-byte', 'aput-char', 'aput-short'];
AGET.forEach((n, i) => def(0x44 + i, n, '23x'));
APUT.forEach((n, i) => def(0x4b + i, n, '23x'));

const FIELD_SUFFIX = ['', '-wide', '-object', '-boolean', '-byte', '-char', '-short'];
FIELD_SUFFIX.forEach((s, i) => {
  def(0x52 + i, 'iget' + s, '22c');
  def(0x59 + i, 'iput' + s, '22c');
  def(0x60 + i, 'sget' + s, '21c');
  def(0x67 + i, 'sput' + s, '21c');
});

const INVOKE = ['invoke-virtual', 'invoke-super', 'invoke-direct', 'invoke-static', 'invoke-interface'];
INVOKE.forEach((n, i) => def(0x6e + i, n, '35c'));
INVOKE.forEach((n, i) => def(0x74 + i, n + '/range', '3rc'));

const UNOPS = [
  'neg-int', 'not-int', 'neg-long', 'not-long', 'neg-float', 'neg-double',
  'int-to-long', 'int-to-float', 'int-to-double',
  'long-to-int', 'long-to-float', 'long-to-double',
  'float-to-int', 'float-to-long', 'float-to-double',
  'double-to-int', 'double-to-long', 'double-to-float',
  'int-to-byte', 'int-to-char', 'int-to-short',
];
UNOPS.forEach((n, i) => def(0x7b + i, n, '12x'));

const BINOPS = [
  'add-int', 'sub-int', 'mul-int', 'div-int', 'rem-int', 'and-int', 'or-int', 'xor-int', 'shl-int', 'shr-int', 'ushr-int',
  'add-long', 'sub-long', 'mul-long', 'div-long', 'rem-long', 'and-long', 'or-long', 'xor-long', 'shl-long', 'shr-long', 'ushr-long',
  'add-float', 'sub-float', 'mul-float', 'div-float', 'rem-float',
  'add-double', 'sub-double', 'mul-double', 'div-double', 'rem-double',
];
BINOPS.forEach((n, i) => {
  def(0x90 + i, n, '23x');
  def(0xb0 + i, n + '/2addr', '12x');
});

const LIT16 = [
  'add-int/lit16', 'rsub-int', 'mul-int/lit16', 'div-int/lit16', 'rem-int/lit16',
  'and-int/lit16', 'or-int/lit16', 'xor-int/lit16',
];
LIT16.forEach((n, i) => def(0xd0 + i, n, '22s'));
const LIT8 = [
  'add-int/lit8', 'rsub-int/lit8', 'mul-int/lit8', 'div-int/lit8', 'rem-int/lit8',
  'and-int/lit8', 'or-int/lit8', 'xor-int/lit8', 'shl-int/lit8', 'shr-int/lit8', 'ushr-int/lit8',
];
LIT8.forEach((n, i) => def(0xd8 + i, n, '22b'));

def(0xfa, 'invoke-polymorphic', '45cc');
def(0xfb, 'invoke-polymorphic/range', '4rcc');
def(0xfc, 'invoke-custom', '35c');
def(0xfd, 'invoke-custom/range', '3rc');
def(0xfe, 'const-method-handle', '21c');
def(0xff, 'const-method-type', '21c');

export interface SwitchCase {
  key: number;
  targetPc: number;
}

export interface Payload {
  pc: number;
  kind: 'packed' | 'sparse' | 'fill';
  size: number;
  units: number;
  firstKey?: number;
  keys?: number[];
  relTargets?: number[];
  elementWidth?: number;
  dataPc?: number;
}

export interface DalvikInsn {
  pc: number;
  /** Byte address inside the method (pc * 2). */
  addr: number;
  opcode: number;
  mnemonic: string;
  format: InsnFormat | 'payload';
  size: number;
  regs: number[];
  literal?: number | bigint;
  target?: number;
  index?: number;
  index2?: number;
  argRegs?: number[];
  payload?: Payload;
  switchCases?: SwitchCase[];
  isPayload?: boolean;
}

function s16(v: number): number {
  return (v << 16) >> 16;
}

function i32(u1: number, u2: number): number {
  return (u1 | (u2 << 16)) | 0;
}

function s64(units: ArrayLike<number>, at: number): bigint {
  let v = 0n;
  for (let i = 0; i < 4; i++) v |= BigInt(units[at + 3 - i] ?? 0) << BigInt(i * 16);
  return BigInt.asIntN(64, v);
}

function decodePayload(units: ArrayLike<number>, pc: number): Payload | null {
  const u0 = units[pc];
  if (u0 === 0x0100) {
    const size = units[pc + 1] ?? 0;
    const firstKey = i32(units[pc + 2] ?? 0, units[pc + 3] ?? 0);
    const relTargets: number[] = [];
    for (let i = 0; i < size; i++) {
      const at = pc + 4 + i * 2;
      relTargets.push(i32(units[at] ?? 0, units[at + 1] ?? 0));
    }
    return { pc, kind: 'packed', size, units: 4 + size * 2, firstKey, relTargets };
  }
  if (u0 === 0x0200) {
    const size = units[pc + 1] ?? 0;
    const keys: number[] = [];
    const relTargets: number[] = [];
    for (let i = 0; i < size; i++) {
      const at = pc + 2 + i * 2;
      keys.push(i32(units[at] ?? 0, units[at + 1] ?? 0));
    }
    for (let i = 0; i < size; i++) {
      const at = pc + 2 + size * 2 + i * 2;
      relTargets.push(i32(units[at] ?? 0, units[at + 1] ?? 0));
    }
    return { pc, kind: 'sparse', size, units: 2 + size * 4, keys, relTargets };
  }
  if (u0 === 0x0300) {
    const elementWidth = units[pc + 1] ?? 0;
    const size = ((units[pc + 2] ?? 0) | ((units[pc + 3] ?? 0) << 16)) >>> 0;
    const dataUnits = Math.ceil((elementWidth * size) / 2);
    return { pc, kind: 'fill', size, units: 4 + dataUnits, elementWidth, dataPc: pc + 4 };
  }
  return null;
}

/**
 * Decode a code item's instruction units into instructions with resolved operands.
 * Payload pseudo-instructions are kept in the list with `isPayload: true` so that
 * addresses stay linear; formatters skip them.
 */
export function decodeCode(units: number[] | Uint16Array): DalvikInsn[] {
  const u: ArrayLike<number> = units;
  const out: DalvikInsn[] = [];
  const payloads = new Map<number, Payload>();
  const n = u.length;
  let pc = 0;
  while (pc < n) {
    const u0 = u[pc] & 0xffff;
    if (u0 === 0x0100 || u0 === 0x0200 || u0 === 0x0300) {
      const payload = decodePayload(u, pc);
      if (payload) {
        payloads.set(pc, payload);
        out.push({
          pc, addr: pc * 2, opcode: 0, mnemonic: `<${payload.kind}-switch-payload>`, format: 'payload',
          size: payload.units, regs: [], payload, isPayload: true,
        });
        pc += payload.units;
        continue;
      }
    }
    const op = u0 & 0xff;
    const def = OPCODES[op];
    const hi = (u0 >> 12) & 0xf;
    const lo = (u0 >> 8) & 0xf;
    const AA = (u0 >> 8) & 0xff;
    if (!def) {
      out.push({ pc, addr: pc * 2, opcode: op, mnemonic: `<unknown 0x${op.toString(16).padStart(2, '0')}>`, format: '10x', size: 1, regs: [] });
      pc += 1;
      continue;
    }
    const insn: DalvikInsn = {
      pc, addr: pc * 2, opcode: op, mnemonic: def.name, format: def.format, size: FORMAT_UNITS[def.format], regs: [],
    };
    switch (def.format) {
      case '10x':
        break;
      case '12x':
        insn.regs = [lo, hi];
        break;
      case '11n':
        insn.regs = [lo];
        insn.literal = (hi << 28) >> 28;
        break;
      case '11x':
        insn.regs = [AA];
        break;
      case '10t':
        insn.target = pc + ((AA << 24) >> 24);
        break;
      case '20t':
        insn.target = pc + s16(u[pc + 1] ?? 0);
        break;
      case '22x':
        insn.regs = [AA, u[pc + 1] ?? 0];
        break;
      case '21t':
        insn.regs = [AA];
        insn.target = pc + s16(u[pc + 1] ?? 0);
        break;
      case '21s':
        insn.regs = [AA];
        insn.literal = s16(u[pc + 1] ?? 0);
        break;
      case '21h': {
        insn.regs = [AA];
        const l = s16(u[pc + 1] ?? 0);
        insn.literal = def.name === 'const-wide/high16' ? BigInt(l) << 48n : l << 16;
        break;
      }
      case '21c':
        insn.regs = [AA];
        insn.index = u[pc + 1] ?? 0;
        break;
      case '23x':
        insn.regs = [AA, (u[pc + 1] ?? 0) & 0xff, ((u[pc + 1] ?? 0) >> 8) & 0xff];
        break;
      case '22b': {
        insn.regs = [AA, (u[pc + 1] ?? 0) & 0xff];
        const l = ((u[pc + 1] ?? 0) >> 8) & 0xff;
        insn.literal = l & 0x80 ? l - 256 : l;
        break;
      }
      case '22t':
        insn.regs = [lo, hi];
        insn.target = pc + s16(u[pc + 1] ?? 0);
        break;
      case '22s':
        insn.regs = [lo, hi];
        insn.literal = s16(u[pc + 1] ?? 0);
        break;
      case '22c':
        insn.regs = [lo, hi];
        insn.index = u[pc + 1] ?? 0;
        break;
      case '30t':
        insn.target = pc + i32(u[pc + 1] ?? 0, u[pc + 2] ?? 0);
        break;
      case '32x':
        insn.regs = [u[pc + 1] ?? 0, u[pc + 2] ?? 0];
        break;
      case '31i':
        insn.regs = [AA];
        insn.literal = i32(u[pc + 1] ?? 0, u[pc + 2] ?? 0);
        break;
      case '31t':
        insn.regs = [AA];
        insn.target = pc + i32(u[pc + 1] ?? 0, u[pc + 2] ?? 0);
        break;
      case '31c':
        insn.regs = [AA];
        insn.index = ((u[pc + 1] ?? 0) | ((u[pc + 2] ?? 0) << 16)) >>> 0;
        break;
      case '35c':
      case '45cc': {
        const count = hi;
        const g = (u0 >> 8) & 0xf;
        const u2 = u[pc + 2] ?? 0;
        const all = [u2 & 0xf, (u2 >> 4) & 0xf, (u2 >> 8) & 0xf, (u2 >> 12) & 0xf, g];
        insn.argRegs = all.slice(0, count);
        insn.regs = insn.argRegs;
        insn.index = u[pc + 1] ?? 0;
        if (def.format === '45cc') insn.index2 = u[pc + 3] ?? 0;
        break;
      }
      case '3rc':
      case '4rcc': {
        const count = AA;
        const start = u[pc + 2] ?? 0;
        insn.argRegs = Array.from({ length: count }, (_, k) => start + k);
        insn.regs = insn.argRegs;
        insn.index = u[pc + 1] ?? 0;
        if (def.format === '4rcc') insn.index2 = u[pc + 3] ?? 0;
        break;
      }
      case '51l':
        insn.regs = [AA];
        insn.literal = s64(u, pc + 1);
        break;
      default:
        break;
    }
    out.push(insn);
    pc += insn.size;
  }

  for (const insn of out) {
    if ((insn.mnemonic === 'packed-switch' || insn.mnemonic === 'sparse-switch') && insn.target !== undefined) {
      const payload = payloads.get(insn.target);
      if (payload && payload.relTargets) {
        insn.payload = payload;
        insn.switchCases = payload.relTargets.map((rel, i) => ({
          key: payload.kind === 'packed' ? (payload.firstKey ?? 0) + i : (payload.keys?.[i] ?? 0),
          targetPc: insn.pc + rel,
        }));
      }
    }
  }
  return out;
}

export interface RefResolver {
  string(index: number): string;
  type(index: number): string;
  field(index: number): string;
  method(index: number): string;
  proto(index: number): string;
  methodHandle?(index: number): string;
  callSite?(index: number): string;
}

/** Label for a code-unit offset; addresses are shown in bytes. */
export function labelForPc(pc: number): string {
  return '.L' + ((pc * 2) >>> 0).toString(16).padStart(4, '0');
}

function kindOfRef(insn: DalvikInsn): 'string' | 'type' | 'field' | 'method' | 'proto' | 'callsite' | 'handle' | null {
  const m = insn.mnemonic;
  const f = insn.format;
  if (f === '21c' || f === '31c') {
    if (m === 'const-string' || m === 'const-string/jumbo') return 'string';
    if (m === 'const-class' || m === 'check-cast' || m === 'new-instance') return 'type';
    if (m.startsWith('sget') || m.startsWith('sput')) return 'field';
    if (m === 'const-method-handle') return 'handle';
    if (m === 'const-method-type') return 'proto';
  }
  if (f === '22c') {
    if (m === 'instance-of' || m === 'new-array') return 'type';
    if (m.startsWith('iget') || m.startsWith('iput')) return 'field';
  }
  if (f === '35c' || f === '3rc') {
    if (m.startsWith('invoke-virtual') || m.startsWith('invoke-super') || m.startsWith('invoke-direct')
      || m.startsWith('invoke-static') || m.startsWith('invoke-interface')) return 'method';
    if (m.startsWith('invoke-custom')) return 'callsite';
    if (m.startsWith('filled-new-array')) return 'type';
  }
  if (f === '45cc' || f === '4rcc') return 'method';
  return null;
}

/** Resolve the primary reference of an instruction to Smali text (without comment). */
export function resolveRef(insn: DalvikInsn, res: RefResolver): { kind: string; text: string } | null {
  if (insn.index === undefined) return null;
  const kind = kindOfRef(insn);
  if (!kind) return null;
  const i = insn.index;
  switch (kind) {
    case 'string': return { kind, text: `"${escapeString(res.string(i))}"` };
    case 'type': return { kind, text: res.type(i) };
    case 'field': return { kind, text: res.field(i) };
    case 'method': return { kind, text: res.method(i) };
    case 'proto': return { kind, text: res.proto(i) };
    case 'callsite': return { kind, text: res.callSite ? res.callSite(i) : `call_site@${i}` };
    case 'handle': return { kind, text: res.methodHandle ? res.methodHandle(i) : `method_handle@${i}` };
    default: return null;
  }
}

function registerList(insn: DalvikInsn): string {
  if (insn.argRegs === undefined) return '{}';
  if (insn.format === '3rc' || insn.format === '4rcc') {
    if (insn.argRegs.length === 0) return '{}';
    return `{v${insn.argRegs[0]} .. v${insn.argRegs[insn.argRegs.length - 1]}}`;
  }
  return '{' + insn.argRegs.map((r) => 'v' + r).join(', ') + '}';
}

function literalText(insn: DalvikInsn): string {
  const lit = insn.literal;
  if (lit === undefined) return '';
  if (typeof lit === 'bigint') return signedHexLong(lit);
  if (insn.mnemonic.startsWith('const-wide')) return signedHexLong(BigInt(lit));
  return signedHex(lit);
}

/** Format one instruction as a Smali source line (without leading indentation). */
export function formatSmali(insn: DalvikInsn, res: RefResolver): string {
  if (insn.isPayload) return '';
  const m = insn.mnemonic;
  const f = insn.format;
  const R = insn.regs;
  const ref = resolveRef(insn, res);
  const v = (r: number) => 'v' + r;

  switch (f) {
    case '10x':
      return m;
    case '12x':
      return `${m} ${v(R[0])}, ${v(R[1])}`;
    case '11n':
      return `${m} ${v(R[0])}, ${literalText(insn)}`;
    case '11x':
      return `${m} ${v(R[0])}`;
    case '10t':
    case '20t':
    case '30t':
      return `${m} ${labelForPc(insn.target ?? 0)}`;
    case '22x':
      return `${m} ${v(R[0])}, ${v(R[1])}`;
    case '21t':
      return `${m} ${v(R[0])}, ${labelForPc(insn.target ?? 0)}`;
    case '21s':
    case '31i':
    case '51l':
    case '21h':
      return `${m} ${v(R[0])}, ${literalText(insn)}`;
    case '21c':
    case '31c':
      return `${m} ${v(R[0])}, ${ref ? ref.text : '@' + insn.index}`;
    case '23x':
      return `${m} ${v(R[0])}, ${v(R[1])}, ${v(R[2])}`;
    case '22b':
      return `${m} ${v(R[0])}, ${v(R[1])}, ${literalText(insn)}`;
    case '22t':
      return `${m} ${v(R[0])}, ${v(R[1])}, ${labelForPc(insn.target ?? 0)}`;
    case '22s':
      return `${m} ${v(R[0])}, ${v(R[1])}, ${literalText(insn)}`;
    case '22c':
      return `${m} ${v(R[0])}, ${v(R[1])}, ${ref ? ref.text : '@' + insn.index}`;
    case '32x':
      return `${m} ${v(R[0])}, ${v(R[1])}`;
    case '31t':
      return `${m} ${v(R[0])}, ${labelForPc(insn.target ?? 0)}`;
    case '35c':
    case '3rc': {
      const target = ref ? ref.text : '@' + insn.index;
      return `${m} ${registerList(insn)}, ${target}`;
    }
    case '45cc':
    case '4rcc': {
      const target = ref ? ref.text : '@' + insn.index;
      const proto = res.proto(insn.index2 ?? 0);
      return `${m} ${registerList(insn)}, ${target}, ${proto}`;
    }
    default:
      return m;
  }
}
