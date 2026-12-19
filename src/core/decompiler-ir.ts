/** Shared types, value helpers and CFG utilities for the pseudo-Java decompiler. */

import { escapeString } from './bytes';
import { javaType, shortClass, type DexCode } from './dex';
import type { DalvikInsn } from './dalvik';

export interface DecompileLink {
  start: number;
  end: number;
  target: string;
}

export interface DecompileLine {
  text: string;
  kind: 'code' | 'comment' | 'label';
  depth: number;
  links: DecompileLink[];
}

export interface DecompileResult {
  className: string;
  methodName: string;
  signature: string;
  lines: DecompileLine[];
  warnings: string[];
}

export type Term =
  | { k: 'end' }
  | { k: 'goto'; target: number }
  | { k: 'if'; cond: string; inv: string; target: number; fall: number }
  | { k: 'switch'; expr: string; cases: { key: number; target: number }[]; defaultTarget: number };

export interface CfgBlock {
  pc: number;
  pcEnd: number;
  insns: DalvikInsn[];
  succ: number[];
  pred: number[];
  /** Filled by the decompiler; for the CFG view only. */
  termKind: 'goto' | 'if' | 'switch' | 'return' | 'throw' | 'fall' | 'end';
  branchTargets: number[];
}

const M_OPEN = '\u0001';
const M_MID = '\u0002';
const M_CLOSE = '\u0003';

export function link(target: string, label: string): string {
  return `${M_OPEN}${target}${M_MID}${label}${M_CLOSE}`;
}

export function expandLinks(raw: string): { text: string; links: DecompileLink[] } {
  let text = '';
  const links: DecompileLink[] = [];
  let i = 0;
  while (i < raw.length) {
    if (raw[i] === M_OPEN) {
      const mid = raw.indexOf(M_MID, i + 1);
      const end = mid >= 0 ? raw.indexOf(M_CLOSE, mid + 1) : -1;
      if (mid < 0 || end < 0) { text += raw.slice(i); break; }
      const target = raw.slice(i + 1, mid);
      const label = raw.slice(mid + 1, end);
      const start = text.length;
      text += label;
      links.push({ start, end: text.length, target });
      i = end + 1;
    } else {
      text += raw[i];
      i += 1;
    }
  }
  return { text, links };
}

export function stripMarkers(s: string): string {
  return s.replace(/\u0001[^\u0002]*\u0002([^\u0003]*)\u0003/g, '$1');
}

export const ATOM = 100;
export const MEMBER = 95;
const UNARY = 90;
const MUL = 80;
const ADD = 70;
const SHIFT = 60;
export const REL = 50;
const BAND = 35;
const BXOR = 30;
const BOR = 25;
const TERNARY = 10;

type CKind = 'int' | 'long' | 'float' | 'double' | 'string' | 'bool' | 'null';

export interface Val {
  code: string;
  prec: number;
  type?: string;
  ckind?: CKind;
  constVal?: number | bigint | string | boolean | null;
  /** Set by new-instance until the constructor is invoked. */
  newType?: string;
}

export function atom(code: string, extra: Partial<Val> = {}): Val {
  return { code, prec: ATOM, ...extra };
}

export function wrap(v: Val, minPrec: number): string {
  return v.prec < minPrec ? `(${v.code})` : v.code;
}

export function intVal(n: number): Val {
  return { code: String(n | 0), prec: ATOM, type: 'I', ckind: 'int', constVal: n | 0 };
}

export function longVal(n: bigint): Val {
  const v = BigInt.asIntN(64, n);
  return { code: `${v.toString()}L`, prec: ATOM, type: 'J', ckind: 'long', constVal: v };
}

function formatFloat(x: number): string {
  if (Number.isNaN(x)) return 'Float.NaN';
  if (x === Infinity) return 'Float.POSITIVE_INFINITY';
  if (x === -Infinity) return 'Float.NEGATIVE_INFINITY';
  let s = Number.isInteger(x) ? x.toFixed(1) : String(x);
  if (x !== 0 && Math.abs(x) < 1e-3) s = x.toExponential().replace('e', 'E');
  return s + 'f';
}

function formatDouble(x: number): string {
  if (Number.isNaN(x)) return 'Double.NaN';
  if (x === Infinity) return 'Double.POSITIVE_INFINITY';
  if (x === -Infinity) return 'Double.NEGATIVE_INFINITY';
  if (Number.isInteger(x)) return x.toFixed(1);
  return String(x);
}

function floatVal(x: number): Val {
  return { code: formatFloat(x), prec: ATOM, type: 'F', ckind: 'float', constVal: x };
}

function doubleVal(x: number): Val {
  return { code: formatDouble(x), prec: ATOM, type: 'D', ckind: 'double', constVal: x };
}

export function stringVal(s: string): Val {
  return { code: `"${escapeString(s)}"`, prec: ATOM, type: 'Ljava/lang/String;', ckind: 'string', constVal: s };
}

const f32 = new Float32Array(1);
const u32 = new Uint32Array(f32.buffer);
const f64buf = new ArrayBuffer(8);
const f64 = new Float64Array(f64buf);
const u64 = new BigUint64Array(f64buf);

function bitsToFloat(bits: number): number {
  u32[0] = bits >>> 0;
  return f32[0];
}

function bitsToDouble(bits: bigint): number {
  u64[0] = BigInt.asUintN(64, bits);
  return f64[0];
}

function asFloat(v: Val): Val {
  if (v.ckind === 'float') return v;
  if (v.ckind === 'int' && typeof v.constVal === 'number') return floatVal(bitsToFloat(v.constVal));
  if (v.ckind === 'long' && typeof v.constVal === 'bigint') return floatVal(Math.fround(Number(v.constVal)));
  return { ...v, type: 'F', ckind: undefined, constVal: undefined };
}

function asDouble(v: Val): Val {
  if (v.ckind === 'double') return v;
  if (v.ckind === 'long' && typeof v.constVal === 'bigint') return doubleVal(bitsToDouble(v.constVal));
  if (v.ckind === 'int' && typeof v.constVal === 'number') return doubleVal(v.constVal);
  if (v.ckind === 'float' && typeof v.constVal === 'number') return doubleVal(v.constVal);
  return { ...v, type: 'D', ckind: undefined, constVal: undefined };
}

export function arith(op: string, kind: 'int' | 'long' | 'float' | 'double', a0: Val, b0: Val): Val {
  let a = a0;
  let b = b0;
  if (kind === 'float') { a = asFloat(a); b = asFloat(b); }
  if (kind === 'double') { a = asDouble(a); b = asDouble(b); }

  if (a.constVal !== undefined && b.constVal !== undefined) {
    if (kind === 'int' && typeof a.constVal === 'number' && typeof b.constVal === 'number') {
      const x = a.constVal | 0;
      const y = b.constVal | 0;
      let r: number | undefined;
      switch (op) {
        case '+': r = (x + y) | 0; break;
        case '-': r = (x - y) | 0; break;
        case '*': r = Math.imul(x, y); break;
        case '/': if (y !== 0) r = Math.trunc(x / y) | 0; break;
        case '%': if (y !== 0) r = (x % y) | 0; break;
        case '&': r = x & y; break;
        case '|': r = x | y; break;
        case '^': r = x ^ y; break;
        case '<<': r = x << (y & 31); break;
        case '>>': r = x >> (y & 31); break;
        case '>>>': r = x >>> (y & 31); break;
      }
      if (r !== undefined) return intVal(r);
    }
    if (kind === 'long' && typeof a.constVal === 'bigint' && typeof b.constVal === 'bigint') {
      const x = BigInt.asIntN(64, a.constVal);
      const y = BigInt.asIntN(64, b.constVal);
      let r: bigint | undefined;
      const sh = y & 63n;
      switch (op) {
        case '+': r = x + y; break;
        case '-': r = x - y; break;
        case '*': r = x * y; break;
        case '/': if (y !== 0n) r = x / y; break;
        case '%': if (y !== 0n) r = x % y; break;
        case '&': r = x & y; break;
        case '|': r = x | y; break;
        case '^': r = x ^ y; break;
        case '<<': r = x << sh; break;
        case '>>': r = x >> sh; break;
        case '>>>': r = BigInt.asIntN(64, BigInt.asUintN(64, x) >> sh); break;
      }
      if (r !== undefined) return longVal(r);
    }
    if ((kind === 'float' || kind === 'double') && typeof a.constVal === 'number' && typeof b.constVal === 'number') {
      const x = a.constVal;
      const y = b.constVal;
      let r: number | undefined;
      switch (op) {
        case '+': r = x + y; break;
        case '-': r = x - y; break;
        case '*': r = x * y; break;
        case '/': r = x / y; break;
        case '%': r = x % y; break;
      }
      if (r !== undefined) return kind === 'float' ? floatVal(Math.fround(r)) : doubleVal(r);
    }
  }

  let prec: number;
  switch (op) {
    case '*': case '/': case '%': prec = MUL; break;
    case '+': case '-': prec = ADD; break;
    case '<<': case '>>': case '>>>': prec = SHIFT; break;
    case '&': prec = BAND; break;
    case '^': prec = BXOR; break;
    case '|': prec = BOR; break;
    default: prec = ADD;
  }
  const type = kind === 'int' ? 'I' : kind === 'long' ? 'J' : kind === 'float' ? 'F' : 'D';
  const ckind: CKind = kind === 'int' ? 'int' : kind === 'long' ? 'long' : kind === 'float' ? 'float' : 'double';
  return {
    code: `${wrap(a, prec)} ${op} ${wrap(b, prec + 1)}`,
    prec,
    type,
    ckind,
  };
}

export function compareVal(insnName: string, a: Val, b: Val): Val {
  if (insnName === 'cmp-long') {
    const l = a.ckind === 'long' ? a : asDouble(a);
    const r = b.ckind === 'long' ? b : asDouble(b);
    return {
      code: `(${l.code} > ${r.code} ? 1 : (${l.code} == ${r.code} ? 0 : -1))`,
      prec: TERNARY,
      type: 'I',
    };
  }
  const l = asFloat(a);
  const r = asFloat(b);
  const gt = insnName.startsWith('cmpl') ? '>' : '<';
  return {
    code: `(${l.code} ${gt} ${r.code} ? 1 : (${l.code} == ${r.code} ? 0 : -1))`,
    prec: TERNARY,
    type: 'I',
  };
}

export const UNOP_TYPE: Record<string, string> = {
  'neg-int': 'I', 'not-int': 'I', 'neg-long': 'J', 'not-long': 'J', 'neg-float': 'F', 'neg-double': 'D',
  'int-to-long': 'J', 'int-to-float': 'F', 'int-to-double': 'D',
  'long-to-int': 'I', 'long-to-float': 'F', 'long-to-double': 'D',
  'float-to-int': 'I', 'float-to-long': 'J', 'float-to-double': 'D',
  'double-to-int': 'I', 'double-to-long': 'J', 'double-to-float': 'F',
  'int-to-byte': 'B', 'int-to-char': 'C', 'int-to-short': 'S',
};

export function convertVal(op: string, v: Val): Val {
  const to = UNOP_TYPE[op];
  if (op === 'neg-int' || op === 'neg-long' || op === 'neg-float' || op === 'neg-double') {
    if (op === 'neg-int' && v.ckind === 'int' && typeof v.constVal === 'number') return intVal(-(v.constVal | 0));
    if (op === 'neg-long' && v.ckind === 'long' && typeof v.constVal === 'bigint') return longVal(-v.constVal);
    if (op === 'neg-float' && v.ckind === 'float' && typeof v.constVal === 'number') return floatVal(-v.constVal);
    if (op === 'neg-double' && v.ckind === 'double' && typeof v.constVal === 'number') return doubleVal(-v.constVal);
    return { code: `-${wrap(v, UNARY)}`, prec: UNARY, type: to };
  }
  if (op === 'not-int' || op === 'not-long') {
    if (op === 'not-int' && v.ckind === 'int' && typeof v.constVal === 'number') return intVal(~v.constVal);
    if (op === 'not-long' && v.ckind === 'long' && typeof v.constVal === 'bigint') return longVal(~v.constVal);
    return { code: `~${wrap(v, UNARY)}`, prec: UNARY, type: to };
  }
  const cv = v.constVal;
  if (cv !== undefined) {
    const num = typeof cv === 'bigint' ? Number(cv) : typeof cv === 'number' ? cv : NaN;
    const big = typeof cv === 'bigint' ? cv : typeof cv === 'number' ? BigInt(Math.trunc(cv)) : 0n;
    const finite = typeof cv === 'bigint' || (typeof cv === 'number' && Number.isFinite(cv));
    switch (op) {
      case 'int-to-long': if (typeof cv === 'number') return longVal(BigInt(cv | 0)); break;
      case 'int-to-float': if (typeof cv === 'number') return floatVal(Math.fround(cv | 0)); break;
      case 'int-to-double': if (typeof cv === 'number') return doubleVal(cv | 0); break;
      case 'long-to-int': if (typeof cv === 'bigint') return intVal(Number(BigInt.asIntN(32, cv))); break;
      case 'long-to-float': if (typeof cv === 'bigint') return floatVal(Math.fround(Number(cv))); break;
      case 'long-to-double': if (typeof cv === 'bigint') return doubleVal(Number(cv)); break;
      case 'float-to-int': if (finite && v.ckind === 'float') return intVal(Math.trunc(num) | 0); break;
      case 'float-to-long': if (finite && typeof cv === 'number') return longVal(BigInt(Math.trunc(num))); break;
      case 'float-to-double': if (typeof cv === 'number') return doubleVal(num); break;
      case 'double-to-int': if (finite && typeof cv === 'number') return intVal(Math.trunc(num) | 0); break;
      case 'double-to-long': if (finite && typeof cv === 'number') return longVal(big); break;
      case 'double-to-float': if (typeof cv === 'number') return floatVal(Math.fround(num)); break;
      case 'int-to-byte': if (typeof cv === 'number') return intVal((cv << 24) >> 24); break;
      case 'int-to-char': if (typeof cv === 'number') return intVal(cv & 0xffff); break;
      case 'int-to-short': if (typeof cv === 'number') return intVal((cv << 16) >> 16); break;
    }
  }
  return { code: `(${javaType(to)}) ${wrap(v, UNARY)}`, prec: UNARY, type: to };
}

/** Present a value in a context that expects a Java type (booleans, null). */
export function forType(v: Val, expected?: string): string {
  if (!expected) return v.code;
  if (expected === 'Z' && v.ckind === 'int' && (v.constVal === 0 || v.constVal === 1)) {
    return v.constVal ? 'true' : 'false';
  }
  if ((expected.startsWith('L') || expected.startsWith('[')) && v.ckind === 'int' && v.constVal === 0) {
    return 'null';
  }
  return v.code;
}

function isTerminator(i: DalvikInsn): boolean {
  const m = i.mnemonic;
  return m.startsWith('goto') || m.startsWith('if-') || m === 'packed-switch' || m === 'sparse-switch'
    || m.startsWith('return') || m === 'throw';
}

/** Build the basic-block CFG. Fallthrough edges are represented as term {k:'goto', target: next}. */
export function computeCfg(code: DexCode): CfgBlock[] {
  const insns = code.insns.filter((i) => !i.isPayload);
  if (insns.length === 0) return [];
  const byPc = new Map<number, DalvikInsn>();
  for (const i of insns) byPc.set(i.pc, i);
  const leaders = new Set<number>([insns[0].pc]);
  for (let k = 0; k < insns.length; k++) {
    const insn = insns[k];
    if (isTerminator(insn) && k + 1 < insns.length) leaders.add(insns[k + 1].pc);
    // fill-array-data targets a data payload, not code.
    if (insn.mnemonic !== 'fill-array-data' && insn.target !== undefined && byPc.has(insn.target)) {
      leaders.add(insn.target);
    }
    if (insn.switchCases) for (const sc of insn.switchCases) if (byPc.has(sc.targetPc)) leaders.add(sc.targetPc);
  }
  for (const t of code.tries) for (const h of t.handlers) if (byPc.has(h.addr)) leaders.add(h.addr);

  const rawBlocks: { pc: number; insns: DalvikInsn[] }[] = [];
  let cur: DalvikInsn[] = [];
  for (let k = 0; k < insns.length; k++) {
    const insn = insns[k];
    if (cur.length > 0 && leaders.has(insn.pc)) {
      rawBlocks.push({ pc: cur[0].pc, insns: cur });
      cur = [];
    }
    cur.push(insn);
  }
  if (cur.length) rawBlocks.push({ pc: cur[0].pc, insns: cur });

  const pcToBlock = new Map<number, number>();
  rawBlocks.forEach((b, idx) => pcToBlock.set(b.pc, idx));

  const blocks: CfgBlock[] = rawBlocks.map((rb, idx) => ({
    pc: rb.pc,
    pcEnd: idx + 1 < rawBlocks.length ? rawBlocks[idx + 1].pc : code.units.length,
    insns: rb.insns,
    succ: [],
    pred: [],
    termKind: 'end',
    branchTargets: [],
  }));

  for (let b = 0; b < blocks.length; b++) {
    const blk = blocks[b];
    const last = blk.insns[blk.insns.length - 1];
    const next = b + 1 < blocks.length ? b + 1 : -1;
    const m = last.mnemonic;
    const succ: number[] = [];
    if (m.startsWith('goto')) {
      const t = last.target !== undefined ? pcToBlock.get(last.target) : undefined;
      blk.termKind = 'goto';
      if (t !== undefined) { succ.push(t); blk.branchTargets.push(t); }
    } else if (m.startsWith('if-')) {
      const t = last.target !== undefined ? pcToBlock.get(last.target) : undefined;
      blk.termKind = 'if';
      if (t !== undefined) { succ.push(t); blk.branchTargets.push(t); }
      if (next >= 0) succ.push(next);
    } else if (m === 'packed-switch' || m === 'sparse-switch') {
      blk.termKind = 'switch';
      for (const sc of last.switchCases ?? []) {
        const t = pcToBlock.get(sc.targetPc);
        if (t !== undefined) { succ.push(t); blk.branchTargets.push(t); }
      }
      if (next >= 0) succ.push(next);
    } else if (m.startsWith('return')) {
      blk.termKind = 'return';
    } else if (m === 'throw') {
      blk.termKind = 'throw';
    } else {
      blk.termKind = next >= 0 ? 'fall' : 'end';
      if (next >= 0) succ.push(next);
    }
    blk.succ = [...new Set(succ)];
  }
  blocks.forEach((blk, idx) => { for (const s of blk.succ) blocks[s].pred.push(idx); });
  return blocks;
}

export function pcToIndex(blocks: CfgBlock[], pc: number | undefined): number | undefined {
  if (pc === undefined) return undefined;
  return blocks.findIndex((b) => b.pc === pc);
}

export function defUse(insn: DalvikInsn): { def: number[]; use: number[] } {
  const m = insn.mnemonic;
  const r = insn.regs;
  if (m === 'nop' || m.startsWith('goto') || m === 'fill-array-data') return { def: [], use: [] };
  if (m.startsWith('move-result') || m === 'move-exception') return { def: r.length ? [r[0]] : [], use: [] };
  if (m.startsWith('move')) return { def: [r[0]], use: [r[1]] };
  if (m.startsWith('return')) return { def: [], use: m === 'return-void' ? [] : [r[0]] };
  if (m.startsWith('monitor-') || m === 'throw' || m === 'check-cast') return { def: [], use: [r[0]] };
  if (m.startsWith('const') || m === 'new-instance') return { def: [r[0]], use: [] };
  if (m === 'array-length') return { def: [r[0]], use: [r[1]] };
  if (m === 'new-array') return { def: [r[0]], use: [r[1]] };
  if (m.startsWith('filled-new-array')) return { def: [], use: insn.argRegs ?? [] };
  if (m === 'instance-of') return { def: [r[0]], use: [r[1]] };
  if (m.startsWith('aget')) return { def: [r[0]], use: [r[1], r[2]] };
  if (m.startsWith('aput')) return { def: [], use: [r[0], r[1], r[2]] };
  if (m.startsWith('iget')) return { def: [r[0]], use: [r[1]] };
  if (m.startsWith('iput')) return { def: [], use: [r[0], r[1]] };
  if (m.startsWith('sget')) return { def: [r[0]], use: [] };
  if (m.startsWith('sput')) return { def: [], use: [r[0]] };
  if (m.startsWith('invoke-')) return { def: [], use: insn.argRegs ?? [] };
  if (m.startsWith('if-')) return { def: [], use: r };
  if (m === 'packed-switch' || m === 'sparse-switch') return { def: [], use: [r[0]] };
  if (m.startsWith('cmp')) return { def: [r[0]], use: [r[1], r[2]] };
  if (UNOP_TYPE[m]) return { def: [r[0]], use: [r[1]] };
  if (insn.format === '12x') return { def: [r[0]], use: [r[0], r[1]] };
  if (insn.format === '23x') return { def: [r[0]], use: [r[1], r[2]] };
  if (insn.format === '22s' || insn.format === '22b') return { def: [r[0]], use: [r[1]] };
  return { def: [], use: r };
}

export function classNameOf(desc: string): string {
  if (desc.startsWith('L') && desc.endsWith(';')) return desc.slice(1, -1).replace(/\//g, '.').replace(/\$/g, '.');
  return desc;
}

export function typeName(desc: string): string {
  if (desc.startsWith('[')) return javaType(desc);
  if (desc.startsWith('L') && desc.endsWith(';')) return shortClass(desc);
  return javaType(desc);
}

export function javaTypeNameForClass(desc: string): string {
  if (desc.startsWith('[') || !desc.startsWith('L')) return javaType(desc);
  const full = desc.slice(1, -1).replace(/\//g, '.');
  if (full.startsWith('java.lang.')) return full.slice('java.lang.'.length);
  return shortClass(desc);
}

export function parseBinop(m: string): { op: string; kind: 'int' | 'long' | 'float' | 'double' } | null {
  if (m.startsWith('rsub-int')) return { op: '-', kind: 'int' };
  const stripped = m.replace(/\/2addr$/, '').replace(/\/lit(8|16)$/, '');
  const mm = /^(add|sub|mul|div|rem|and|or|xor|shl|shr|ushr)-(int|long|float|double)$/.exec(stripped);
  if (!mm) return null;
  const opMap: Record<string, string> = {
    add: '+', sub: '-', mul: '*', div: '/', rem: '%', and: '&', or: '|', xor: '^', shl: '<<', shr: '>>', ushr: '>>>',
  };
  return { op: opMap[mm[1]], kind: mm[2] as 'int' | 'long' | 'float' | 'double' };
}
