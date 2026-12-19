/** Lifting of Dalvik basic blocks into statements and a terminator. */

import { javaType, shortClass, type DexCode, type DexFile } from './dex';
import type { DalvikInsn } from './dalvik';
import {
  ATOM, MEMBER, REL, UNOP_TYPE, arith, atom, compareVal, convertVal, forType, intVal, javaTypeNameForClass,
  link, longVal, parseBinop, stringVal, typeName, wrap,
  type CfgBlock, type Term, type Val,
} from './decompiler-ir';

export interface Lifted {
  stmts: string[];
  flush: string[];
  term: Term;
}

export interface LiftContext {
  dex: DexFile;
  code: DexCode;
  blocks: CfgBlock[];
  returnType: string;
  pcToBlock: Map<number, number>;
  liveOut: Set<number>[];
  regName: (r: number) => string;
  baseVal: (r: number) => Val;
}

export function liftBlock(ctx: LiftContext, bIdx: number): Lifted {
  const { dex, code, blocks, pcToBlock, liveOut, regName, baseVal } = ctx;
  const blockIdxOfPc = (pc: number | undefined): number | undefined => (pc === undefined ? undefined : pcToBlock.get(pc));
  const blk = blocks[bIdx];
  const env = new Map<number, Val>();
  const dirty = new Set<number>();
  const stmts: string[] = [];
  const touched = new Set<number>();
  for (let r = 0; r < code.registersSize; r++) env.set(r, baseVal(r));
  const valOf = (r: number): Val => env.get(r) ?? baseVal(r);
  const setPure = (r: number, v: Val, markDirty = true) => {
    env.set(r, v);
    if (markDirty) { dirty.add(r); touched.add(r); }
  };
  const emitStmtAssign = (r: number, codeText: string, type?: string) => {
    stmts.push(`${regName(r)} = ${codeText};`);
    env.set(r, { ...baseVal(r), type });
    dirty.delete(r);
    touched.add(r);
  };

  let term: Term | null = null;

  const buildArgs = (mr: NonNullable<DexFile['methodRefs'][number]>, regs: number[], start: number): string[] => {
    const out: string[] = [];
    let pos = start;
    for (const p of mr.proto.params) {
      const reg = regs[pos];
      const v = reg === undefined ? atom('?') : valOf(reg);
      out.push(forType(v, p));
      pos += p === 'J' || p === 'D' ? 2 : 1;
    }
    return out;
  };

  const makeIfTerm = (insn: DalvikInsn): Term | null => {
    const targetIdx = blockIdxOfPc(insn.target);
    const fallIdx = bIdx + 1 < blocks.length ? bIdx + 1 : undefined;
    if (targetIdx === undefined || fallIdx === undefined) return null;
    const r = insn.regs;
    let cond: string;
    let inv: string;
    const m = insn.mnemonic;
    if (m.endsWith('z')) {
      const v = valOf(r[0]);
      const map: Record<string, [string, string]> = {
        'if-eqz': ['==', '!='], 'if-nez': ['!=', '=='], 'if-ltz': ['<', '>='],
        'if-gez': ['>=', '<'], 'if-gtz': ['>', '<='], 'if-lez': ['<=', '>'],
      };
      const pair = map[m];
      if (!pair) return null;
      const lhs = wrap(v, REL);
      const isRef = !!v.type && (v.type.startsWith('L') || v.type.startsWith('['));
      const zero = isRef && (m === 'if-eqz' || m === 'if-nez') ? 'null' : '0';
      cond = `${lhs} ${pair[0]} ${zero}`;
      inv = `${lhs} ${pair[1]} ${zero}`;
    } else {
      const a = valOf(r[0]);
      const b = valOf(r[1]);
      const map: Record<string, [string, string]> = {
        'if-eq': ['==', '!='], 'if-ne': ['!=', '=='], 'if-lt': ['<', '>='],
        'if-ge': ['>=', '<'], 'if-gt': ['>', '<='], 'if-le': ['<=', '>'],
      };
      const pair = map[m];
      if (!pair) return null;
      cond = `${wrap(a, REL)} ${pair[0]} ${wrap(b, REL + 1)}`;
      inv = `${wrap(a, REL)} ${pair[1]} ${wrap(b, REL + 1)}`;
    }
    return { k: 'if', cond, inv, target: targetIdx, fall: fallIdx };
  };

  const insns = blk.insns;
  for (let k = 0; k < insns.length; k++) {
    const insn = insns[k];
    const m = insn.mnemonic;
    const r = insn.regs;

    if (m === 'nop' || m === 'fill-array-data') continue;
    if (m.startsWith('move-result')) continue; // consumed by lookahead

    if (m === 'move-exception') {
      const ex: Val = { code: 'e', prec: ATOM, type: 'Ljava/lang/Throwable;' };
      setPure(r[0], ex, true);
      continue;
    }
    if (m.startsWith('move')) {
      setPure(r[0], valOf(r[1]), true);
      continue;
    }
    if (m === 'const/4' || m === 'const/16' || m === 'const' || m === 'const/high16') {
      setPure(r[0], intVal(Number(insn.literal ?? 0)));
      continue;
    }
    if (m.startsWith('const-wide')) {
      const lit = insn.literal;
      setPure(r[0], longVal(typeof lit === 'bigint' ? lit : BigInt(lit ?? 0)));
      continue;
    }
    if (m === 'const-string' || m === 'const-string/jumbo') {
      const s = dex.strings[insn.index ?? 0] ?? '';
      setPure(r[0], stringVal(s));
      continue;
    }
    if (m === 'const-class') {
      const t = dex.types[insn.index ?? 0] ?? 'Ljava/lang/Object;';
      setPure(r[0], { code: `${javaTypeNameForClass(t)}.class`, prec: ATOM, type: 'Ljava/lang/Class;' });
      continue;
    }
    if (m === 'const-method-handle' || m === 'const-method-type') {
      setPure(r[0], { code: 'null /* method handle */', prec: ATOM, type: 'Ljava/lang/Object;', ckind: 'null', constVal: null });
      continue;
    }
    if (m === 'check-cast') {
      const t = dex.types[insn.index ?? 0] ?? 'Ljava/lang/Object;';
      const v = valOf(r[0]);
      env.set(r[0], { ...v, type: t });
      continue;
    }
    if (m === 'instance-of') {
      const t = dex.types[insn.index ?? 0] ?? 'Ljava/lang/Object;';
      const v = valOf(r[1]);
      setPure(r[0], { code: `${wrap(v, REL)} instanceof ${typeName(t)}`, prec: REL, type: 'Z' });
      continue;
    }
    if (m === 'array-length') {
      const arr = valOf(r[1]);
      setPure(r[0], { code: `${wrap(arr, MEMBER)}.length`, prec: MEMBER, type: 'I' });
      continue;
    }
    if (m === 'new-instance') {
      const t = dex.types[insn.index ?? 0] ?? 'Ljava/lang/Object;';
      setPure(r[0], { code: '', prec: ATOM, newType: t, type: t }, false);
      dirty.delete(r[0]);
      continue;
    }
    if (m === 'new-array') {
      const t = dex.types[insn.index ?? 0] ?? '[Ljava/lang/Object;';
      const size = valOf(r[1]);
      const elem = javaType(t.startsWith('[') ? t.slice(1) : t);
      setPure(r[0], { code: `new ${elem}[${size.code}]`, prec: ATOM, type: t });
      continue;
    }
    if (m.startsWith('filled-new-array')) {
      const t = dex.types[insn.index ?? 0] ?? '[Ljava/lang/Object;';
      const elem = javaType(t.startsWith('[') ? t.slice(1) : t);
      const args = (insn.argRegs ?? []).map((reg) => valOf(reg).code);
      const arr = { code: `new ${elem}[]{${args.join(', ')}}`, prec: ATOM, type: t };
      const nextInsn = insns[k + 1];
      if (nextInsn && nextInsn.mnemonic.startsWith('move-result')) {
        emitStmtAssign(nextInsn.regs[0], arr.code, t);
        k++;
      }
      continue;
    }
    if (m.startsWith('aget')) {
      const arr = valOf(r[1]);
      const idx = valOf(r[2]);
      const t = m === 'aget-wide' ? 'J' : m === 'aget-object' ? 'Ljava/lang/Object;' : m === 'aget-boolean' ? 'Z' : m === 'aget-byte' ? 'B' : m === 'aget-char' ? 'C' : m === 'aget-short' ? 'S' : 'I';
      setPure(r[0], { code: `${wrap(arr, MEMBER)}[${idx.code}]`, prec: MEMBER, type: t });
      continue;
    }
    if (m.startsWith('aput')) {
      const arr = valOf(r[0]);
      const idx = valOf(r[1]);
      const v = valOf(r[2]);
      stmts.push(`${wrap(arr, MEMBER)}[${idx.code}] = ${v.code};`);
      continue;
    }
    if (m.startsWith('iget') || m.startsWith('iput')) {
      const fr = dex.fieldRefs[insn.index ?? 0];
      const name = fr?.name ?? '?';
      const ftype = fr?.type ?? 'I';
      const objReg = r[1];
      let obj = valOf(objReg);
      if (!obj.code) obj = baseVal(objReg);
      const access = `${wrap(obj, MEMBER)}.${name}`;
      if (m.startsWith('iget')) {
        setPure(r[0], { code: access, prec: MEMBER, type: ftype });
      } else {
        const v = valOf(r[0]);
        stmts.push(`${access} = ${forType(v, ftype)};`);
      }
      continue;
    }
    if (m.startsWith('sget') || m.startsWith('sput')) {
      const fr = dex.fieldRefs[insn.index ?? 0];
      const access = `${shortClass(fr?.classType ?? 'L?;')}.${fr?.name ?? '?'}`;
      const ftype = fr?.type ?? 'I';
      if (m.startsWith('sget')) {
        setPure(r[0], { code: access, prec: MEMBER, type: ftype });
      } else {
        const v = valOf(r[0]);
        stmts.push(`${access} = ${forType(v, ftype)};`);
      }
      continue;
    }
    if (m.startsWith('invoke-')) {
      if (m.startsWith('invoke-custom')) {
        stmts.push('// invoke-custom (not decompiled)');
        continue;
      }
      const mr = dex.methodRefs[insn.index ?? 0];
      if (!mr) { stmts.push('// invalid method reference'); continue; }
      const isStatic = m.startsWith('invoke-static');
      const argRegs = insn.argRegs ?? [];
      const argsStr = buildArgs(mr, argRegs, isStatic ? 0 : 1).join(', ');
      const recvReg = isStatic ? -1 : argRegs[0];
      const recv = recvReg >= 0 ? valOf(recvReg) : undefined;
      const isCtor = mr.name === '<init>';
      const callName = isCtor ? shortClass(mr.classType) : isStatic ? `${shortClass(mr.classType)}.${mr.name}` : mr.name;

      if (isCtor && m.startsWith('invoke-direct') && recv?.newType) {
        const fresh = `${link(mr.ref, `new ${shortClass(recv.newType)}`)}(${argsStr})`;
        emitStmtAssign(recvReg, fresh, recv.newType);
        continue;
      }
      let callCode: string;
      if (isStatic) {
        callCode = `${link(mr.ref, callName)}(${argsStr})`;
      } else if (isCtor) {
        if (recv && recv.code === 'this') {
          callCode = `${link(mr.ref, 'super')}(${argsStr})`;
        } else {
          const rv = recv && recv.code ? recv : atom(regName(recvReg));
          callCode = `${wrap(rv, MEMBER)}.${link(mr.ref, 'new')}(${argsStr})`;
        }
      } else {
        const rv = recv && recv.code ? recv : atom(regName(recvReg));
        callCode = `${wrap(rv, MEMBER)}.${link(mr.ref, callName)}(${argsStr})`;
      }
      const nextInsn = insns[k + 1];
      const resultReg = nextInsn?.mnemonic.startsWith('move-result') ? nextInsn.regs[0] : undefined;
      const hasResult = resultReg !== undefined;
      const destReg = resultReg ?? -1;
      // StringBuilder.append returns `this`; keep the source readable as a statement.
      if (!isStatic && !isCtor && hasResult && destReg === recvReg
        && (mr.name === 'append' || mr.name === 'appendCodePoint')
        && (mr.classType.includes('StringBuilder') || mr.classType.includes('StringBuffer'))) {
        const rv = recv && recv.code ? recv : atom(regName(recvReg));
        stmts.push(`${wrap(rv, MEMBER)}.${link(mr.ref, mr.name)}(${argsStr});`);
        k++;
        continue;
      }
      if (hasResult) {
        emitStmtAssign(destReg, callCode, mr.proto.returnType);
        k++;
      } else {
        stmts.push(`${callCode};`);
      }
      continue;
    }
    if (UNOP_TYPE[m]) {
      const v = valOf(r[1]);
      setPure(r[0], convertVal(m, v));
      continue;
    }
    if (m.startsWith('cmp')) {
      setPure(r[0], compareVal(m, valOf(r[1]), valOf(r[2])));
      continue;
    }
    const bin = parseBinop(m);
    if (bin) {
      const { op, kind } = bin;
      let lhs: Val;
      let rhs: Val;
      if (m.endsWith('/2addr')) {
        lhs = valOf(r[0]);
        rhs = valOf(r[1]);
      } else if (m.endsWith('/lit8') || m.endsWith('/lit16') || m === 'rsub-int') {
        if (m === 'rsub-int' || m.startsWith('rsub-int/')) {
          lhs = intVal(Number(insn.literal ?? 0));
          rhs = valOf(r[1]);
        } else {
          lhs = valOf(r[1]);
          rhs = intVal(Number(insn.literal ?? 0));
        }
      } else {
        lhs = valOf(r[1]);
        rhs = valOf(r[2]);
      }
      const res = arith(op, kind, lhs, rhs);
      setPure(r[0], res);
      continue;
    }
    if (m.startsWith('if-')) {
      const t = makeIfTerm(insn);
      term = t ?? { k: 'end' };
      break;
    }
    if (m.startsWith('goto')) {
      const t = blockIdxOfPc(insn.target);
      term = t !== undefined ? { k: 'goto', target: t } : { k: 'end' };
      break;
    }
    if (m === 'packed-switch' || m === 'sparse-switch') {
      const expr = valOf(r[0]).code;
      const cases: { key: number; target: number }[] = [];
      const fallIdx = bIdx + 1 < blocks.length ? bIdx + 1 : blocks.length;
      if (insn.switchCases?.length) {
        for (const sc of insn.switchCases) {
          const ti = blockIdxOfPc(sc.targetPc);
          if (ti !== undefined) cases.push({ key: sc.key, target: ti });
        }
        term = { k: 'switch', expr, cases, defaultTarget: fallIdx };
      } else {
        term = { k: 'end' };
      }
      break;
    }
    if (m === 'return-void') {
      stmts.push('return;');
      term = { k: 'end' };
      break;
    }
    if (m.startsWith('return')) {
      const v = valOf(r[0]);
      stmts.push(`return ${forType(v, ctx.returnType)};`);
      term = { k: 'end' };
      break;
    }
    if (m === 'throw') {
      stmts.push(`throw ${valOf(r[0]).code};`);
      term = { k: 'end' };
      break;
    }
    if (m === 'monitor-enter' || m === 'monitor-exit') {
      stmts.push(`// ${m} ${regName(r[0])}`);
      continue;
    }
    // Unknown opcode: keep a visible marker rather than silently dropping it.
    stmts.push(`// unhandled: ${m}`);
  }

  if (!term) {
    term = bIdx + 1 < blocks.length ? { k: 'goto', target: bIdx + 1 } : { k: 'end' };
  }

  const live = liveOut[bIdx];
  const flush: string[] = [];
  for (const r of [...live].sort((a, b) => a - b)) {
    if (!dirty.has(r)) continue;
    const v = env.get(r);
    if (!v || !v.code || v.code === regName(r)) continue;
    flush.push(`${regName(r)} = ${v.code};`);
    dirty.delete(r);
  }
  return { stmts, flush, term };
}
