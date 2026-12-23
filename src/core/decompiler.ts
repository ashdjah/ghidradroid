/** Heuristic pseudo-Java decompiler for Dalvik methods (beta). */

import { accessFlagNames, getMethodCode, javaType, type DexFile, type DexMethod } from './dex';
import {
  ATOM, classNameOf, computeCfg, defUse, expandLinks, pcToIndex, stripMarkers,
  type CfgBlock, type DecompileLine, type DecompileResult, type Val,
} from './decompiler-ir';
import { liftBlock, type LiftContext, type Lifted } from './decompiler-lift';
import { simplifyDecompiledLines } from './decompiler-post';

export { computeCfg, type CfgBlock, type DecompileLine, type DecompileResult } from './decompiler-ir';

type AstNode =
  | { k: 'mark'; idx: number }
  | { k: 'line'; text: string }
  | { k: 'if'; cond: string; then: AstNode[]; else_?: AstNode[] }
  | { k: 'while'; cond: string | null; headerStmts: string[]; breakCond?: string; headerFlush?: string[]; body: AstNode[] }
  | { k: 'switch'; expr: string; cases: { titles: string[]; body: AstNode[] }[] };

export function decompileMethod(dex: DexFile, method: DexMethod): DecompileResult {
  const code = getMethodCode(dex, method);
  const warnings: string[] = [];
  const className = classNameOf(method.classType);
  const flags = accessFlagNames(method.access, 'method').filter((f) => f !== 'constructor');
  const firstReg = code ? code.registersSize - code.insSize : 0;

  const paramInfo = new Map<number, { name: string; type: string }>();
  let argIndex = 0;
  if (code) {
    let reg = firstReg;
    if (!method.isStatic) {
      paramInfo.set(reg, { name: 'this', type: method.classType });
      reg += 1;
    }
    for (const p of method.proto.params) {
      paramInfo.set(reg, { name: method.isStatic ? `p${argIndex}` : `p${argIndex + 1}`, type: p });
      reg += p === 'J' || p === 'D' ? 2 : 1;
      argIndex++;
    }
  }
  const regName = (r: number): string => paramInfo.get(r)?.name ?? `v${r}`;
  const baseVal = (r: number): Val => {
    const pi = paramInfo.get(r);
    return { code: pi ? pi.name : `v${r}`, prec: ATOM, type: pi?.type };
  };

  const paramList = method.proto.params.map((p, i) => `${javaType(p)} ${method.isStatic ? `p${i}` : `p${i + 1}`}`).join(', ');
  const dispName = method.name === '<init>' ? className : method.name === '<clinit>' ? '<clinit>' : method.name;
  const signature = `${flags.length ? flags.join(' ') + ' ' : ''}${method.proto.returnType === 'V' && method.name === '<init>' ? '' : javaType(method.proto.returnType) + ' '}${dispName}(${paramList})`;

  if (!code) {
    return {
      className, methodName: method.name, signature,
      lines: [{ text: '// no code (abstract or native method)', kind: 'comment', depth: 0, links: [] }],
      warnings: ['No code item for this method.'],
    };
  }

  let blocks: CfgBlock[];
  try {
    blocks = computeCfg(code);
  } catch (e) {
    return {
      className, methodName: method.name, signature,
      lines: [{ text: `// decompilation failed: ${(e as Error).message}`, kind: 'comment', depth: 0, links: [] }],
      warnings: ['CFG construction failed.'],
    };
  }
  if (blocks.length === 0) {
    return {
      className, methodName: method.name, signature,
      lines: [{ text: '// empty method', kind: 'comment', depth: 0, links: [] }],
      warnings: [],
    };
  }

  const handlerTypes = new Map<number, string[]>();
  for (const t of code.tries) {
    for (const h of t.handlers) {
      const idx = pcToIndex(blocks, h.addr);
      if (idx === undefined) continue;
      const arr = handlerTypes.get(idx) ?? [];
      arr.push(h.type ?? 'any');
      handlerTypes.set(idx, arr);
    }
  }

  const liveIn: Set<number>[] = blocks.map(() => new Set<number>());
  const liveOut: Set<number>[] = blocks.map(() => new Set<number>());
  {
    const gen: Set<number>[] = [];
    const kill: Set<number>[] = [];
    for (const blk of blocks) {
      const g = new Set<number>();
      const k = new Set<number>();
      for (const insn of blk.insns) {
        const { def, use } = defUse(insn);
        for (const u of use) if (!k.has(u)) g.add(u);
        for (const d of def) k.add(d);
      }
      gen.push(g);
      kill.push(k);
    }
    let changed = true;
    let iter = 0;
    while (changed && iter++ < 200) {
      changed = false;
      for (let b = blocks.length - 1; b >= 0; b--) {
        const out = new Set<number>();
        for (const s of blocks[b].succ) for (const r of liveIn[s]) out.add(r);
        const inn = new Set<number>(gen[b]);
        for (const r of out) if (!kill[b].has(r)) inn.add(r);
        const sameOut = out.size === liveOut[b].size && [...out].every((r) => liveOut[b].has(r));
        const sameIn = inn.size === liveIn[b].size && [...inn].every((r) => liveIn[b].has(r));
        if (!sameOut || !sameIn) {
          liveOut[b] = out;
          liveIn[b] = inn;
          changed = true;
        }
      }
    }
  }
  const pcToBlock = new Map<number, number>();
  blocks.forEach((b, i) => pcToBlock.set(b.pc, i));

  const liftCtx: LiftContext = { dex, code, blocks, returnType: method.proto.returnType, pcToBlock, regName, baseVal, liveOut };

  // Lift every block up-front; a failure in one block degrades gracefully.
  const lifted: Lifted[] = blocks.map((_, i): Lifted => {
    try {
      return liftBlock(liftCtx, i);
    } catch (e) {
      warnings.push(`block @${blocks[i].pc.toString(16)} failed: ${(e as Error).message}`);
      return { stmts: ['// decompilation error in this block'], flush: [], term: { k: 'end' } };
    }
  });

  const labelName = (idx: number): string => 'L' + ((blocks[idx].pc * 2) >>> 0).toString(16).padStart(4, '0');
  const labelUsed = new Set<number>();
  const emitted = new Set<number>();
  handlerTypes.forEach((_, idx) => labelUsed.add(idx));

  interface SCtx {
    loop?: { header: number; exit: number };
    cont: Set<number>;
    regionStop: number;
  }

  interface RegionInfo { ok: boolean; exits: Set<number> }
  const regionInfo = (start: number, end: number, allowedPreds: Set<number>): RegionInfo => {
    const exits = new Set<number>();
    if (start >= end || start < 0 || end > blocks.length) return { ok: false, exits };
    for (let b = start; b < end; b++) {
      const blk = blocks[b];
      if (handlerTypes.has(b)) return { ok: false, exits };
      for (const p of blk.pred) {
        if ((p < start || p >= end) && !allowedPreds.has(p)) return { ok: false, exits };
      }
      for (const s of blk.succ) if (s < start || s >= end) exits.add(s);
    }
    return { ok: true, exits };
  };

  const loopInfo = (h: number): { exit: number; bodyStart: number } | null => {
    const t = lifted[h].term;
    if (t.k !== 'if' || handlerTypes.has(h)) return null;
    const exit = t.target;
    if (exit <= h + 1 || exit > blocks.length) return null;
    if (t.fall !== h + 1 || h + 1 >= blocks.length) return null;
    const info = regionInfo(h + 1, exit, new Set([h]));
    if (!info.ok) return null;
    for (const e of info.exits) if (e !== h && e !== exit) return null;
    if (!info.exits.has(h)) return null;
    return { exit, bodyStart: h + 1 };
  };

  const line = (text: string): AstNode => ({ k: 'line', text });

  const emitBlock = (i: number, stop: number, ctx: SCtx, out: AstNode[]): void => {
    if (emitted.has(i)) return;
    emitted.add(i);
    const lf = lifted[i];
    const term = lf.term;
    out.push({ k: 'mark', idx: i });

    const handler = handlerTypes.get(i);
    if (handler) {
      const names = handler.map((t) => (t === 'any' ? 'any' : javaType(t)));
      out.push(line(`// handler for ${names.join(' | ')}`));
    }

    const loop = loopInfo(i);
    if (loop) {
      const bodyCtx: SCtx = { loop: { header: i, exit: loop.exit }, cont: new Set(), regionStop: loop.exit };
      if (lf.stmts.length === 0 && lf.flush.length === 0 && term.k === 'if') {
        const w: AstNode = { k: 'while', cond: term.inv, headerStmts: [], body: [] };
        out.push(w);
        emitRegion(loop.bodyStart, loop.exit, bodyCtx, w.body);
      } else if (term.k === 'if') {
        const w: AstNode = { k: 'while', cond: null, headerStmts: lf.stmts, breakCond: term.cond, headerFlush: lf.flush, body: [] };
        out.push(w);
        emitRegion(loop.bodyStart, loop.exit, bodyCtx, w.body);
      } else {
        for (const s of lf.stmts) out.push(line(s));
        for (const s of lf.flush) out.push(line(s));
      }
      return;
    }

    for (const s of lf.stmts) out.push(line(s));
    for (const s of lf.flush) out.push(line(s));

    const jump = (target: number, text: string): void => {
      labelUsed.add(target);
      out.push(line(`${text} ${labelName(target)};`));
    };

    switch (term.k) {
      case 'end':
        return;
      case 'goto': {
        const t = term.target;
        if (t === i + 1) return;
        if (ctx.loop) {
          if (t === ctx.loop.header) {
            if (!(i + 1 >= stop)) out.push(line('continue;'));
            return;
          }
          if (t === ctx.loop.exit) {
            if (!(i + 1 >= stop)) out.push(line('break;'));
            return;
          }
        }
        if (ctx.cont.has(t) && i + 1 >= stop) return;
        jump(t, 'goto');
        return;
      }
      case 'if': {
        const T = term.target;
        const F = term.fall;
        if (F === i + 1 && T > F) {
          const fl = loopInfo(F);
          if (fl && fl.exit === T) {
            const ft = lifted[F].term;
            if (ft.k === 'if' && ft.cond === term.cond) return;
          }
        }
        if (ctx.loop && T === ctx.loop.exit) {
          out.push(line(`if (${term.cond}) break;`));
          return;
        }
        if (ctx.loop && T === ctx.loop.header) {
          out.push(line(`if (${term.cond}) continue;`));
          return;
        }
        if (T > F && T <= stop) {
          const info = regionInfo(F, T, new Set([i]));
          if (info.ok && [...info.exits].every((e) => e === T)) {
            const thenNodes: AstNode[] = [];
            emitRegion(F, T, { ...ctx, cont: new Set([...ctx.cont, T]), regionStop: T }, thenNodes);
            out.push({ k: 'if', cond: term.inv, then: thenNodes });
            return;
          }
          if (info.ok && info.exits.size === 1) {
            const J = [...info.exits][0];
            if (J > T && J <= stop) {
              const elseInfo = regionInfo(T, J, new Set([i]));
              if (elseInfo.ok && [...elseInfo.exits].every((e) => e === J)) {
                const takenNodes: AstNode[] = [];
                const fallNodes: AstNode[] = [];
                emitRegion(T, J, { ...ctx, cont: new Set([...ctx.cont, J]), regionStop: J }, takenNodes);
                emitRegion(F, T, { ...ctx, cont: new Set([...ctx.cont, J]), regionStop: T }, fallNodes);
                out.push({ k: 'if', cond: term.cond, then: takenNodes, else_: fallNodes });
                return;
              }
            }
          }
        }
        jump(T, `if (${term.cond}) goto`);
        return;
      }
      case 'switch': {
        const targets = new Set<number>([term.defaultTarget, ...term.cases.map((c) => c.target)]);
        let canInline = true;
        for (const t of targets) {
          const tb = blocks[t];
          if (!tb || t === i || handlerTypes.has(t) || lifted[t].term.k !== 'end' || emitted.has(t)) { canInline = false; break; }
          for (const p of tb.pred) if (p !== i) { canInline = false; break; }
          if (!canInline) break;
        }
        if (canInline) {
          const byTarget = new Map<number, number[]>();
          for (const c of term.cases) {
            const arr = byTarget.get(c.target) ?? [];
            arr.push(c.key);
            byTarget.set(c.target, arr);
          }
          const caseNodes: { titles: string[]; body: AstNode[] }[] = [];
          const ordered = [...byTarget.entries()].sort((a, b) => Math.min(...a[1]) - Math.min(...b[1]));
          const dt = term.defaultTarget;
          for (const [t, keys] of ordered) {
            emitted.add(t);
            keys.sort((a, b) => a - b);
            const titles = keys.map((k) => `case ${k}:`);
            if (t === dt) titles.push('default:');
            caseNodes.push({
              titles,
              body: lifted[t].stmts.map((s) => line(s)),
            });
          }
          if (!byTarget.has(dt) && blocks[dt]) {
            emitted.add(dt);
            caseNodes.push({ titles: ['default:'], body: lifted[dt].stmts.map((s) => line(s)) });
          }
          out.push({ k: 'switch', expr: term.expr, cases: caseNodes });
          return;
        }
        const lines: string[] = [`switch (${term.expr}) {`];
        for (const c of term.cases) {
          labelUsed.add(c.target);
          lines.push(`    case ${c.key}: goto ${labelName(c.target)};`);
        }
        if (term.defaultTarget !== i + 1 && term.defaultTarget < blocks.length) {
          labelUsed.add(term.defaultTarget);
          lines.push(`    default: goto ${labelName(term.defaultTarget)};`);
        }
        lines.push('}');
        for (const l of lines) out.push(line(l));
        return;
      }
    }
  };

  function emitRegion(start: number, stop: number, ctx: SCtx, out: AstNode[]): void {
    let i = start;
    while (i < stop) {
      if (emitted.has(i)) { i++; continue; }
      emitBlock(i, stop, ctx, out);
      i++;
    }
  }

  const root: AstNode[] = [];
  try {
    emitRegion(0, blocks.length, { cont: new Set(), regionStop: blocks.length }, root);
  } catch (e) {
    warnings.push(`structuring error: ${(e as Error).message}`);
    root.length = 0;
    root.push(line(`// structuring failed: ${(e as Error).message}`));
    for (let b = 0; b < blocks.length; b++) {
      for (const s of lifted[b].stmts) root.push(line(s));
      for (const s of lifted[b].flush) root.push(line(s));
    }
  }

  interface RawLine { text: string; depth: number; kind: DecompileLine['kind'] }

  const render = (nodes: AstNode[], depth: number, out: RawLine[]): void => {
    for (const n of nodes) {
      if (n.k === 'mark') {
        if (labelUsed.has(n.idx)) out.push({ text: `${labelName(n.idx)}:`, depth, kind: 'label' });
      } else if (n.k === 'line') {
        out.push({ text: n.text, depth, kind: n.text.trimStart().startsWith('//') ? 'comment' : 'code' });
      } else if (n.k === 'if') {
        const thenLines: RawLine[] = [];
        const elseLines: RawLine[] = [];
        render(n.then, depth + 1, thenLines);
        if (n.else_) render(n.else_, depth + 1, elseLines);
        if (thenLines.length === 0 && elseLines.length === 0) continue;
        out.push({ text: `if (${n.cond}) {`, depth, kind: 'code' });
        out.push(...thenLines);
        if (elseLines.length > 0) {
          out.push({ text: '} else {', depth, kind: 'code' });
          out.push(...elseLines);
        }
        out.push({ text: '}', depth, kind: 'code' });
      } else if (n.k === 'while') {
        if (n.cond !== null) {
          out.push({ text: `while (${n.cond}) {`, depth, kind: 'code' });
        } else {
          out.push({ text: 'while (true) {', depth, kind: 'code' });
          for (const s of n.headerStmts) out.push({ text: s, depth: depth + 1, kind: s.trimStart().startsWith('//') ? 'comment' : 'code' });
          if (n.breakCond) out.push({ text: `if (${n.breakCond}) break;`, depth: depth + 1, kind: 'code' });
          for (const s of n.headerFlush ?? []) out.push({ text: s, depth: depth + 1, kind: 'code' });
        }
        render(n.body, depth + 1, out);
        out.push({ text: '}', depth, kind: 'code' });
      } else if (n.k === 'switch') {
        out.push({ text: `switch (${n.expr}) {`, depth, kind: 'code' });
        for (const c of n.cases) {
          for (const t of c.titles) out.push({ text: t, depth: depth + 1, kind: 'code' });
          if (c.body.length === 0) {
            out.push({ text: 'break;', depth: depth + 2, kind: 'code' });
          } else {
            render(c.body, depth + 2, out);
          }
        }
        out.push({ text: '}', depth, kind: 'code' });
      }
    }
  };

  const rawLines: RawLine[] = [];
  render(root, 0, rawLines);

  for (let i = 0; i + 1 < rawLines.length; i++) {
    const a = rawLines[i];
    const b = rawLines[i + 1];
    if (a.kind !== 'code' || b.kind !== 'code' || a.depth !== b.depth) continue;
    const ma = /^([vp]\d+) = (.+);$/.exec(stripMarkers(a.text));
    if (!ma) continue;
    const varName = ma[1];
    const bText = stripMarkers(b.text);
    if (bText === `return ${varName};` || bText === `throw ${varName};`) {
      // Find the raw expression including link markers between " = " and the final ";".
      const eq = a.text.indexOf(' = ');
      const exprRaw = eq >= 0 ? a.text.slice(eq + 3, a.text.endsWith(';') ? -1 : undefined) : '';
      if (exprRaw && !exprRaw.includes('?')) {
        const verb = bText.startsWith('return') ? 'return' : 'throw';
        rawLines[i] = { text: `${verb} ${exprRaw};`, depth: b.depth, kind: 'code' };
        rawLines.splice(i + 1, 1);
        i--;
      }
    }
  }

  const simplified = simplifyDecompiledLines(rawLines, method.proto.returnType);
  const resultLines: DecompileLine[] = simplified.map((l) => {
    const exp = expandLinks(l.text);
    return { text: exp.text, kind: l.kind, depth: l.depth, links: exp.links };
  });

  return { className, methodName: method.name, signature, lines: resultLines, warnings };
}
